docker-postfix
==============

[![Build](https://github.com/guidohu/docker-postfix/actions/workflows/build.yml/badge.svg?branch=master)](https://github.com/guidohu/docker-postfix/actions/workflows/build.yml)

**Note** This project is forked from [catatnight/docker-postfix](https://github.com/catatnight/docker-postfix) to provide the same functionality with updated packages.

An authenticated SMTP relay: Postfix with SMTP authentication (Cyrus SASL, sasldb) in a Docker container, based on Debian 13 (trixie), Postfix 3.10.

* Only authenticated clients can relay. Everyone else, including the local and Docker networks, is refused.
* There is no local delivery. The container only relays: directly to the recipients' mail servers, or through another SMTP server (see [Relay host](#relay-host)).
* Legacy devices are supported: TLS 1.0, 1.1, 1.2 and 1.3 are accepted, and for devices that cannot process SHA-256 certificates the container can present a SHA-1 one (see [Legacy TLS](#legacy-tls)).

## Ports

| Port | Protocol | TLS | AUTH |
|------|----------|-----|------|
| 25   | SMTP       | STARTTLS optional | only after STARTTLS (see `allow_plaintext_auth`) |
| 465  | SMTPS      | implicit TLS, often called "SSL" in device settings | required for relaying |
| 587  | Submission | STARTTLS required | required for relaying |

## Image

Published automatically to the GitHub Container Registry by the CI workflow, for `linux/amd64` and `linux/arm64`. An image is only published after all tests have passed:

```bash
docker pull ghcr.io/guidohu/docker-postfix/postfix:latest
```

| Tag | Meaning |
|-----|---------|
| `latest` | current `master`; also rebuilt every week with the latest Debian security updates |
| `1.2.3`, `1.2`, `1` | releases, from git tags `v1.2.3` |
| `sha-abc1234` | a specific commit |

To build it yourself instead: `docker build -t ghcr.io/guidohu/docker-postfix/postfix .`

## Usage

### docker compose (recommended)

```bash
printf 'user1:pwd1\nuser2:pwd2\n' > smtp_users.txt   # one user:password per line
chmod 600 smtp_users.txt
# edit maildomain in docker-compose.yml, put certificates into assets/certs/
docker compose up -d
```

[docker-compose.yml](docker-compose.yml) passes the credentials as a secret file, drops capabilities, persists the mail queue and limits log size.

### docker run

```bash
docker run -d --name postfix --restart unless-stopped \
    -p 25:25 -p 465:465 -p 587:587 \
    -e maildomain=mail.example.com \
    -e smtp_user_file=/run/secrets/smtp_users \
    -v "$PWD/smtp_users.txt:/run/secrets/smtp_users:ro" \
    -v /path/to/certs:/etc/postfix/certs:ro \
    --cap-drop ALL \
    --cap-add DAC_OVERRIDE --cap-add SETUID --cap-add SETGID \
    --security-opt no-new-privileges:true \
    ghcr.io/guidohu/docker-postfix/postfix:latest
```

### Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `maildomain` | yes | Hostname of the relay and SASL realm, e.g. `mail.example.com` |
| `smtp_user_file` | one of these two | Path to a file with one `user:password` per line. Blank lines and `#` comments are ignored |
| `smtp_user` | one of these two | `user1:pwd1,user2:pwd2`. Passwords may not contain `,`. Visible in `docker inspect`, so prefer `smtp_user_file` |
| `smtp_realms` | no | Extra login domains, comma-separated, e.g. `example.com`. Every user can then also log in as `user@example.com`, with the same password and the same sender permissions. See [Client settings](#client-settings) |
| `smtp_senders` | no | Extra sender permissions, comma-separated: `address:user` or `@domain:user`. See [Sender addresses](#sender-addresses) |
| `smtp_sender_file` | no | The same, one `address:user` or `@domain:user` per line |
| `restrict_senders` | no | `yes` (default) restricts each login to its own sender addresses. `no` allows any sender address |
| `max_recipients` | no | Maximum recipients per message, default `2`. Additional recipients are refused with `452 4.5.3 Error: too many recipients` |
| `auth_rate_limit` | no | Maximum AUTH commands (login attempts, successful or not) per client IP per minute, default `5`. Each port (25, 465, 587) is counted separately. Raise it if many clients share one IP (NAT) or a client sends more than a few messages a minute; lower it, e.g. to `3`, to slow down password guessing further |
| `tls_min_version` | no | `TLSv1` (default), `TLSv1.1`, `TLSv1.2` or `TLSv1.3` |
| `tls_exclude_ciphers` | no | OpenSSL ciphers or cipher types the server must not use, separated by commas or spaces, e.g. `kDHE` (no DHE key exchange). Default: none. See [Legacy TLS](#legacy-tls) |
| `selfsigned_cert_digest` | no | `sha256` (default) or `sha1`: signature of the self-signed certificate generated when no certificate is mounted. `sha1` only for old devices that cannot process SHA-256 certificates, see [Legacy TLS](#legacy-tls) |
| `allow_plaintext_auth` | no | `yes` allows AUTH on port 25 without TLS, for devices that cannot do TLS at all. Default `no` |
| `relayhost` | no | Send all mail through this SMTP server, e.g. `[stalwart]:587`, instead of to the recipients' mail servers. Several, separated by commas, are tried in order. See [Relay host](#relay-host) |
| `relay_user_file` | no | Path to a file with one `user:password` line, to log in to the relay host |
| `relay_tls` | no | TLS towards the relay host: `encrypt` (default: TLS required, certificate not checked), `verify` or `secure` (certificate checked), `may` (TLS if offered) or `none` |

User names may contain letters, digits and `. _ + -`.

### Certificates

Put a certificate (`*.crt`, including any intermediate certificates) and its key (`*.key`) in the directory mounted at `/etc/postfix/certs`. If no certificate is found, a self-signed RSA 2048 certificate for `maildomain` is generated when the container starts, signed with SHA-256 (or SHA-1 with `selfsigned_cert_digest=sha1`). Use a real certificate if your clients verify certificates. With a self-signed certificate, a client that does not verify it can be intercepted without noticing (man in the middle).

### Relay host

By default the container delivers mail directly to each recipient's mail server (found through DNS MX records). With `relayhost` set, it hands all mail to another SMTP server instead, for example a local mail server that does the actual delivery. Old devices then only talk to this container with the TLS they support, and the relay host only sees a modern TLS 1.2 or 1.3 connection.

```yaml
    environment:
      relayhost: "[stalwart]:587"
      relay_user_file: /run/secrets/relay_auth   # one line: user:password
    secrets:
      - smtp_users
      - relay_auth
```

* **Format:** `[host]:port`. Square brackets mean "connect to this host", without an MX lookup; use them for a specific server. `host` can be a hostname, a Docker service name or an IPv4 address; IPv6 is written `[ipv6:2001:db8::1]`. Without a port, 25 is used.
* **Several relay hosts:** `[mx1.example.com]:587, [mx2.example.com]:587` are tried in that order.
* **Ports:** 587 and 25 use STARTTLS. Port 465 uses implicit TLS, so it cannot be mixed with other ports in one `relayhost`.
* **TLS:** TLS 1.2 or newer is required (`relay_tls=encrypt`). The relay host's certificate is not checked, which suits a server on the same host or Docker network. Use `verify` if the relay host has a certificate for the name in `relayhost`.
* **Login:** with `relay_user_file`, the container logs in to the relay host with SMTP AUTH. The password is never sent without TLS. It is stored in a file readable only by root and the `postfix` group, not in `main.cf`.
* **Sender addresses:** the relay host sees the device's envelope sender (`MAIL FROM`). The account in `relay_user_file` must be allowed to send as every sender address your users may use (see [Sender addresses](#sender-addresses)). Otherwise the relay host must trust this container's IP address and accept relaying from it without a login.
* **Rejections:** mail the relay host rejects is bounced to the sender. Mail it does not accept temporarily, or when it cannot be reached, stays in the queue and is retried.

Example for [Stalwart](https://stalw.art) on the same Docker network: create an account for the relay in Stalwart and allow it to send as your devices' sender addresses (or whole domains). Then set `relayhost: "[stalwart]:587"` (the Stalwart service name) and put `relay@example.com:password` into the file given by `relay_user_file`.

### Client settings

* Server: `maildomain`, port 465 (SSL/TLS) or 587 (STARTTLS)
* Username: `user@mail.example.com`, i.e. the user name followed by `@` and the `maildomain`. Plain `user` works too, and so does `user@<realm>` for each realm in `smtp_realms`. For example, with `smtp_realms=example.com` a device can log in as `printer@example.com`. Other domains are refused, even with the right password
* Password: as set for that user
* Supported mechanisms: PLAIN, LOGIN, CRAM-MD5

### Sender addresses

A logged-in user may only send with envelope sender addresses (`MAIL FROM`) it owns. Other senders are rejected with `553 5.7.1 ... Sender address rejected: not owned by user ...`. So a stolen password cannot be used to send mail as arbitrary addresses.

* Every user owns `user@maildomain`.
* Grant more with `smtp_senders` or `smtp_sender_file`:
  * `scanner@example.com:printer` lets user `printer` send as that exact address.
  * `@example.com:alice` lets `alice` send as any address in `example.com`.
  * The user can be written as `alice`, `alice@mail.example.com` or `alice@<realm>` (`smtp_realms`). One address may be granted to several users.
* The null sender `<>` (normally used only for bounces) is rejected.
* Each permission is logged when the container starts.

```bash
-e smtp_senders="scanner@example.com:printer,@example.com:alice"
```

Limitation: Postfix checks the envelope sender, not the `From:` header shown in mail clients. A user could still put a different address in `From:`. Receiving servers that check DMARC will reject or flag such mail when the `From:` domain publishes a DMARC policy and differs from the envelope domain. A `From:` header inside your own domain is not caught. Set `restrict_senders=no` to switch the check off. This is not recommended.

## Security

### Hardening built in

* **Relaying:** only authenticated clients may relay, and there are no trusted networks.
* **Sender addresses:** each login may only use the sender addresses it owns (see above).
* **Login:** AUTH is only offered over TLS (unless `allow_plaintext_auth=yes`). DIGEST-MD5 and NTLM are not offered.
* **Brute-force limits:** each client IP gets at most `auth_rate_limit` AUTH attempts (default 5), 60 connections and 20 parallel connections per minute. A session is disconnected after 5 errors, for example 5 failed logins.
* **Recipients per message:** at most `max_recipients` (default 2), which limits how much spam one message sent with a stolen password can reach.
* **SMTP smuggling:** protection is on (`smtpd_forbid_bare_newline = normalize`), and legacy clients that send bare LF line endings still work.
* **Credentials:** they are read from a secret file and removed from the environment before Postfix starts. The SASL database is readable, but not writable, by the `postfix` user.
* **Information leaks:** no VRFY command, no Postfix version in the banner, and the authenticated user name is not added to message headers.

### Root inside the container

Postfix's `master` process must run as uid 0. This is enforced in its source code ("the master command is reserved for the superuser"), and it needs root to drop privileges for its other processes. This image:

* runs every Postfix daemon that handles network traffic or mail (`smtpd`, `smtp`, `cleanup`, `qmgr`, …) as the unprivileged `postfix` user,
* removes all services that would run as root (`local`, `virtual`, `pipe` transports), so `master` is the only root process. The smoke test checks this.

That remaining root process keeps only three capabilities. The smoke test checks this:

| Capability | Why Postfix needs it |
|------------|----------------------|
| `SETUID`, `SETGID` | to start every daemon as the unprivileged `postfix` user |
| `DAC_OVERRIDE` | `master` creates its sockets in queue directories owned by `postfix` |

No capability is needed for ports below 1024, because Docker allows unprivileged binding inside the container's network namespace. With `network_mode: host`, add `NET_BIND_SERVICE`.

**Running on other ports does not avoid root.** Postfix checks the user id, not the port. To make root inside the container an unprivileged user on the host, use a user namespace:

* **Podman:** `podman run --userns=auto ...` gives each container its own unprivileged uid range. Rootless Podman does this for all containers.
* **Docker:** run the daemon in [rootless mode](https://docs.docker.com/engine/security/rootless/), or enable [user namespace remapping](https://docs.docker.com/engine/security/userns-remap/) for the daemon.

Rootless runtimes cannot publish host ports below 1024 by default. Either map high host ports to the container (`-p 2525:25 -p 2465:465 -p 2587:587`) and point devices at those, or allow low ports on the host with `sysctl net.ipv4.ip_unprivileged_port_start=25`. The container itself keeps listening on 25, 465 and 587.

### Things you should do yourself

* **Don't expose the relay to the internet** unless you have to. Bind the ports to a LAN address (`"192.168.1.10:587:587"`) or firewall them. An SMTP AUTH port on the internet is scanned and brute-forced constantly.
* **Rate limits and NAT:** the limits are per client IP. If Docker or a NAT device makes every client appear with the same IP (e.g. Docker Desktop, or some userland-proxy setups), the limits apply to all clients together.
* **Consider fail2ban** on the host, matching `SASL .* authentication failed` in the container logs, for long-term bans.
* **Update the image regularly** (`docker compose pull && docker compose up -d`). CI publishes a rebuilt `latest` with Debian security updates every week.
* **Raise `tls_min_version`** to `TLSv1.2` once no legacy device needs TLS 1.0/1.1.

## Legacy TLS

With `tls_min_version=TLSv1` (default) the container accepts TLS 1.0 to 1.3. OpenSSL 3 normally refuses TLS 1.0/1.1 and SHA-1, but Postfix runs the server side of opportunistic TLS at OpenSSL security level 0, so old printers, scanners and appliances can still connect. SSLv2/SSLv3 are not compiled into Debian's OpenSSL and cannot be enabled.

The cipher list is Postfix's `medium` list. Since Postfix 3.6, the `low` and `export` grades no longer exist, and Postfix excludes SEED, IDEA, 3DES, RC2, RC4, RC5, DSS and MD5. A device that only offers those cannot connect. Exclude more with `tls_exclude_ciphers`.

TLS details for each connection are logged to stdout (`docker logs postfix`). That helps when a device fails to connect.

### Devices that cannot process SHA-256 certificates

Some old devices (with a TLS library from around 2008, e.g. OpenSSL 0.9.8) break off the handshake with `SSL alert number 40` (handshake failure) right after the server sent its certificate. Every certificate a public CA issues today, including Let's Encrypt, is signed with SHA-256, and these devices cannot process that. If such a device does not verify certificates (most do not), give it a self-signed certificate signed with SHA-1:

```yaml
    environment:
      selfsigned_cert_digest: sha1   # self-signed RSA 2048 certificate, signed with SHA-1
      tls_exclude_ciphers: kDHE      # no DHE key exchange: plain RSA (e.g. AES256-SHA)
    # and do NOT mount a certificate into /etc/postfix/certs
```

This applies to every port, so use it for a container that serves only such devices. Clients that verify certificates will reject the self-signed certificate. The SHA-1 signature does not make it weaker than any other self-signed certificate: a device that does not verify certificates cannot detect an impostor server either way. The connection is still encrypted.

`kDHE` makes the server choose plain RSA key exchange instead of DHE with 2048-bit parameters, which some of these devices cannot handle either. The smoke test replays the handshake of such a scanner (TLS 1.0, 18 cipher suites, no extensions) and checks that the server answers with `AES256-SHA` and a SHA-1 certificate.

To see what a device sends, raise the TLS log level until the next restart: `docker compose exec postfix sh -c 'postconf -e smtpd_tls_loglevel=3 && postfix reload'`. The log then shows the handshake messages in hex.

## Testing

[tests/smoke-test.sh](tests/smoke-test.sh) starts the image with the hardened settings and checks the following:

* authenticated relaying works on ports 25, 465 and 587;
* sender ownership: own, granted and foreign addresses, plus the null sender;
* unauthenticated relaying and wrong passwords are refused;
* AUTH is not offered without TLS;
* TLS 1.0–1.3 are accepted;
* at most `max_recipients` recipients per message are accepted;
* `auth_rate_limit` refuses AUTH commands over the limit;
* only `master` runs as root, and it holds only `DAC_OVERRIDE`, `SETUID` and `SETGID`;
* a restart does not duplicate configuration;
* with `relayhost`, mail goes through an upstream relay (a second instance of this image) with STARTTLS on 587 and implicit TLS on 465, logs in there, and falls back to the next relay host in the list; invalid relay settings are refused at start-up;
* with `selfsigned_cert_digest=sha1` and `tls_exclude_ciphers=kDHE`, the captured handshake of a legacy scanner gets `AES256-SHA` and a SHA-1 certificate, and a message is relayed over TLS 1.0 with `AES256-SHA`.

It needs `docker`, `swaks` and `openssl`:

```bash
docker build -t docker-postfix:test . && tests/smoke-test.sh docker-postfix:test
```

The GitHub Actions workflow [.github/workflows/build.yml](.github/workflows/build.yml) lints the scripts and the Dockerfile, builds the image and runs the smoke test on every push to any branch and on every pull request. On `master`, version tags and the weekly run, it then publishes the image to `ghcr.io/guidohu/docker-postfix/postfix` (see [Image](#image)). The weekly run picks up Debian security updates. The badge at the top shows the result for `master`.

## Reference
+ [Postfix SASL Howto](https://www.postfix.org/SASL_README.html)
+ [Postfix TLS support](https://www.postfix.org/TLS_README.html)
+ [Postfix SMTP smuggling](https://www.postfix.org/smtp-smuggling.html)
