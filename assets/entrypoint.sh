#!/bin/bash
#
# Configure Postfix as an authenticated SMTP relay and run it in the foreground.
#
# This script is idempotent: it rewrites all configuration on every container
# start, so restarting the container never duplicates settings.
#
# Environment:
#   maildomain            (required) hostname / SASL realm, e.g. mail.example.com
#   smtp_user_file        path to a file with one "user:password" per line
#                         (preferred, e.g. a Docker secret in /run/secrets/...)
#   smtp_user             user1:pwd1[,user2:pwd2,...] - used if smtp_user_file
#                         is not set. Visible in "docker inspect"; avoid.
#   smtp_realms           extra SASL realms, comma-separated, e.g. example.com:
#                         every user can also log in as user@example.com, with
#                         the same password (it is the same user)
#   restrict_senders      "yes" (default): a logged-in user may only use the
#                         envelope sender addresses it owns. "no": any sender.
#   smtp_senders          extra sender permissions, comma-separated
#                         "address:user" or "@domain:user" entries
#   smtp_sender_file      same, one "address:user" / "@domain:user" per line
#                         (every user always owns user@maildomain)
#   max_recipients        maximum recipients per message (default 2)
#   auth_rate_limit       maximum AUTH commands (login attempts) per client
#                         IP and port per minute (default 5)
#   tls_min_version       TLSv1 (default), TLSv1.1, TLSv1.2 or TLSv1.3
#   tls_exclude_ciphers   extra OpenSSL ciphers or cipher types the server
#                         must not use, e.g. "kDHE" (default: none)
#   selfsigned_cert_digest  sha256 (default) or sha1: signature of the
#                         self-signed certificate that is generated when no
#                         certificate is mounted. sha1 for old devices that
#                         cannot process SHA-256 certificates.
#   allow_plaintext_auth  "yes" to allow AUTH on port 25 without TLS.
#                         Default "no": AUTH is only offered after TLS.
#   relayhost             deliver all mail through these SMTP servers instead
#                         of the recipients' MX hosts, e.g. "[stalwart]:587".
#                         Several, separated by commas, are tried in order.
#   relay_user_file       path to a file with one "user:password" line, used
#                         to log in (SMTP AUTH) to the relay host(s)
#   relay_tls             TLS towards the relay host(s): none, may,
#                         encrypt (default), verify or secure

set -euo pipefail

log() { echo "entrypoint: $*" >&2; }
die() { log "ERROR: $*"; exit 1; }

############
# Validate input
############
: "${maildomain:?maildomain must be set, e.g. -e maildomain=mail.example.com}"
hostname_re='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$'
[[ "$maildomain" =~ $hostname_re ]] || die "maildomain '$maildomain' is not a valid hostname"

allow_plaintext_auth="${allow_plaintext_auth:-no}"
case "$allow_plaintext_auth" in
  yes) tls_auth_only=no
       log "WARNING: allow_plaintext_auth=yes - passwords may be sent unencrypted on port 25" ;;
  no)  tls_auth_only=yes ;;
  *)   die "allow_plaintext_auth must be 'yes' or 'no'" ;;
esac

tls_min_version="${tls_min_version:-TLSv1}"
case "$tls_min_version" in
  TLSv1|TLSv1.1|TLSv1.2|TLSv1.3) ;;
  *) die "tls_min_version must be one of TLSv1, TLSv1.1, TLSv1.2, TLSv1.3" ;;
esac

tls_exclude_ciphers="${tls_exclude_ciphers:-}"
if [[ -n "$tls_exclude_ciphers" ]]; then
  [[ "$tls_exclude_ciphers" =~ ^[A-Za-z0-9_.+-]+([ ,]+[A-Za-z0-9_.+-]+)*$ ]] \
    || die "tls_exclude_ciphers must be cipher names or types separated by commas or spaces, e.g. kDHE"
fi

selfsigned_cert_digest="${selfsigned_cert_digest:-sha256}"
case "$selfsigned_cert_digest" in
  sha256) ;;
  sha1) log "WARNING: selfsigned_cert_digest=sha1 - only for old devices that cannot process SHA-256 certificates" ;;
  *) die "selfsigned_cert_digest must be 'sha256' or 'sha1'" ;;
esac

max_recipients="${max_recipients:-2}"
[[ "$max_recipients" =~ ^[1-9][0-9]{0,3}$ ]] || die "max_recipients must be a number between 1 and 9999"

auth_rate_limit="${auth_rate_limit:-5}"
[[ "$auth_rate_limit" =~ ^[1-9][0-9]{0,3}$ ]] || die "auth_rate_limit must be a number between 1 and 9999"

# SASL realms: maildomain, plus smtp_realms. A user exists in each of them,
# so "alice", "alice@maildomain" and "alice@<realm>" are all the same login.
extra_realms=()
declare -A is_realm=(["${maildomain,,}"]=1)
_r=${smtp_realms:-}
read -r -a _realms <<< "${_r//,/ }"
for _r in "${_realms[@]}"; do
  [[ "$_r" =~ $hostname_re ]] || die "smtp_realms: '$_r' is not a valid domain"
  _r=${_r,,}
  [[ -n "${is_realm[$_r]:-}" ]] && continue
  is_realm[$_r]=1
  extra_realms+=("$_r")
done
unset _realms _r smtp_realms

users=()
if [[ -n "${smtp_user_file:-}" ]]; then
  [[ -r "$smtp_user_file" ]] || die "smtp_user_file '$smtp_user_file' is not readable"
  # One user:password per line; blank lines and #comments are ignored.
  mapfile -t users < <(tr -d '\r' < "$smtp_user_file" | grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' || true)
elif [[ -n "${smtp_user:-}" ]]; then
  IFS=',' read -r -a users <<< "$smtp_user"
else
  die "set smtp_user_file (recommended) or smtp_user"
fi
# Do not hand credentials down to Postfix's environment.
unset smtp_user smtp_user_file

restrict_senders="${restrict_senders:-yes}"
case "$restrict_senders" in
  yes)
    sender_settings="smtpd_sender_login_maps = texthash:/etc/postfix/sender_login
smtpd_sender_restrictions = reject_sender_login_mismatch, check_sender_access texthash:/etc/postfix/sender_access" ;;
  no)
    sender_settings="smtpd_sender_restrictions ="
    log "WARNING: restrict_senders=no - logged-in users may send with any sender address" ;;
  *) die "restrict_senders must be 'yes' or 'no'" ;;
esac

############
# Relay host(s)
############
# Each entry is host, host:port, [host] or [host]:port, as in Postfix's
# relayhost. [host] means "connect to this host", without an MX lookup.
# IPv6 addresses are written [ipv6:2001:db8::1].
relayhost="${relayhost:-}"
relay_tls="${relay_tls:-}"
relay_user_file="${relay_user_file:-}"
relay_entries=()
relay_keys=()
relay_credentials=""
if [[ -n "$relayhost" ]]; then
  read -r -a relay_entries <<< "${relayhost//,/ }"
  (( ${#relay_entries[@]} > 0 )) || die "relayhost is empty"
  label='[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?'
  rhost="$label(\\.$label)*"
  relay_re="^(\\[($rhost|ipv6:[0-9A-Fa-f:.]+)\\]|$rhost)(:([0-9]{1,5}|[A-Za-z][A-Za-z0-9-]*))?\$"
  implicit_tls=0
  for entry in "${relay_entries[@]}"; do
    [[ "$entry" =~ $relay_re ]] || die "invalid relayhost entry '$entry' (expected host, host:port, [host] or [host]:port)"
    if [[ "$entry" == \[* ]]; then
      host_part="${entry%%]*}]"
    else
      host_part="${entry%%:*}"
    fi
    port="${entry#"$host_part"}"
    port="${port#:}"
    port="${port:-25}"
    if [[ "$port" =~ ^[0-9]+$ ]] && (( 10#$port < 1 || 10#$port > 65535 )); then
      die "invalid port in relayhost entry '$entry'"
    fi
    case "$port" in 465|smtps|submissions) implicit_tls=$((implicit_tls + 1)) ;; esac
    # Keys for the SASL password table: Postfix looks up the remote host name
    # and then the destination exactly as written in relayhost.
    bare_host="${host_part#\[}"
    relay_keys+=("${bare_host%]}" "$entry")
  done
  relayhost=$(printf '%s, ' "${relay_entries[@]}")
  relayhost="${relayhost%, }"

  # Port 465 uses implicit TLS ("wrapper mode"), which Postfix can only switch
  # on for all relay hosts together.
  if (( implicit_tls == 0 )); then
    relay_wrappermode=no
  elif (( implicit_tls == ${#relay_entries[@]} )); then
    relay_wrappermode=yes
  else
    die "relayhost mixes port 465 (implicit TLS) with other ports; use 587 (STARTTLS) for all of them"
  fi

  relay_tls="${relay_tls:-encrypt}"
  case "$relay_tls" in
    none|may|encrypt|verify|secure) ;;
    *) die "relay_tls must be one of none, may, encrypt, verify, secure" ;;
  esac
  if [[ "$relay_wrappermode" == yes && ( "$relay_tls" == none || "$relay_tls" == may ) ]]; then
    die "relayhost port 465 needs relay_tls=encrypt, verify or secure"
  fi

  if [[ -n "$relay_user_file" ]]; then
    [[ -r "$relay_user_file" ]] || die "relay_user_file '$relay_user_file' is not readable"
    [[ "$relay_tls" != none ]] || die "relay_tls=none would send the relay password unencrypted"
    relay_credentials=$(tr -d '\r' < "$relay_user_file" | grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' | head -n1 || true)
    [[ "$relay_credentials" == ?*:?* ]] || die "relay_user_file must contain one line user:password"
    [[ "$relay_credentials" =~ ^[^[:space:]].*[^[:space:]]$ ]] \
      || die "the relay user name and password must not start or end with whitespace"
  fi
  if [[ "$relay_tls" == may ]]; then
    log "WARNING: relay_tls=may - mail to the relay host may be sent unencrypted"
  fi
elif [[ -n "$relay_user_file" || -n "$relay_tls" ]]; then
  die "relay_user_file and relay_tls need relayhost"
fi
unset relay_user_file

sender_entries=()
if [[ -n "${smtp_sender_file:-}" ]]; then
  [[ -r "$smtp_sender_file" ]] || die "smtp_sender_file '$smtp_sender_file' is not readable"
  mapfile -t sender_entries < <(tr -d '\r' < "$smtp_sender_file" | grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' || true)
fi
if [[ -n "${smtp_senders:-}" ]]; then
  IFS=',' read -r -a extra_senders <<< "$smtp_senders"
  sender_entries+=("${extra_senders[@]}")
fi

############
# TLS certificate
############
certdir=/etc/postfix/certs
crt=$(find "$certdir" -maxdepth 1 \( -type f -o -type l \) -iname '*.crt' 2>/dev/null | sort | head -n1 || true)
key=$(find "$certdir" -maxdepth 1 \( -type f -o -type l \) -iname '*.key' 2>/dev/null | sort | head -n1 || true)

if [[ -z "$crt" || -z "$key" ]]; then
  # No certificate mounted: use a self-signed one so TLS (and therefore
  # authentication) is always available. RSA is used on purpose because
  # many legacy clients do not support ECDSA certificates.
  # The digest is part of the file name, so changing selfsigned_cert_digest
  # creates a new certificate.
  selfdir=/etc/postfix/selfsigned
  crt=$selfdir/$maildomain-$selfsigned_cert_digest.crt
  key=$selfdir/$maildomain-$selfsigned_cert_digest.key
  if [[ ! -s "$crt" || ! -s "$key" ]]; then
    log "WARNING: no certificate found in $certdir, generating a self-signed $selfsigned_cert_digest one for $maildomain"
    mkdir -p "$selfdir"
    if [[ "$selfsigned_cert_digest" == sha1 ]]; then
      # Exactly the certificate that was tested with a legacy scanner: no
      # extensions beyond OpenSSL's defaults.
      (umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -sha1 -days 3650 \
        -subj "/CN=$maildomain" -keyout "$key" -out "$crt" 2>/dev/null)
    else
      (umask 077 && openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 3650 \
        -subj "/CN=$maildomain" -addext "subjectAltName=DNS:$maildomain" \
        -keyout "$key" -out "$crt" 2>/dev/null)
    fi
  fi
elif [[ "$selfsigned_cert_digest" != sha256 ]]; then
  log "WARNING: selfsigned_cert_digest is ignored because a certificate is mounted in $certdir"
fi
log "using TLS certificate $crt"

relay_passwd=/etc/postfix/relay/passwd
if [[ -n "$relayhost" ]]; then
  outbound_settings="# Outbound: all mail goes to the relay host(s), tried in order (see relayhost).
relayhost = $relayhost
# Also resolve names from /etc/hosts (e.g. Docker extra_hosts).
smtp_host_lookup = dns, native
smtp_tls_security_level = $relay_tls
smtp_tls_wrappermode = $relay_wrappermode
smtp_tls_protocols = >=TLSv1.2
smtp_tls_mandatory_protocols = >=TLSv1.2
smtp_tls_CApath = /etc/ssl/certs
smtp_tls_loglevel = 1"
  if [[ -n "$relay_credentials" ]]; then
    outbound_settings+="

# Log in to the relay host(s). PLAIN and LOGIN only over TLS.
smtp_sasl_auth_enable = yes
smtp_sasl_password_maps = texthash:$relay_passwd
smtp_sasl_security_options = noanonymous, noplaintext
smtp_sasl_tls_security_options = noanonymous"
  fi
else
  outbound_settings="# Outbound TLS (towards destination MX hosts): opportunistic.
smtp_tls_security_level = may
smtp_tls_CApath = /etc/ssl/certs
smtp_tls_loglevel = 1"
fi

############
# main.cf
############
cat > /etc/postfix/main.cf <<EOF
# Generated by entrypoint.sh on every container start - do not edit.
compatibility_level = 3.6

myhostname = $maildomain
myorigin = \$myhostname
smtpd_banner = \$myhostname ESMTP
biff = no
append_dot_mydomain = no
disable_vrfy_command = yes
maillog_file = /dev/stdout

inet_interfaces = all
inet_protocols = all

# Pure relay: no local delivery, nothing is a local destination.
mydestination =
relay_domains =
local_recipient_maps =
local_transport = error:5.1.1 local delivery is disabled
alias_maps =
alias_database =
mynetworks = 127.0.0.0/8 [::1]/128

# Only authenticated clients may relay. Unauthenticated clients are refused,
# including clients on the local/docker network.
smtpd_relay_restrictions = permit_sasl_authenticated, reject_unauth_destination
smtpd_recipient_restrictions =

# Sender address ownership (envelope MAIL FROM), see restrict_senders.
$sender_settings

# SMTP smuggling protection (CVE-2023-51764). "normalize" still accepts
# legacy clients that send bare LF line endings.
smtpd_forbid_bare_newline = normalize
smtpd_forbid_bare_newline_exclusions = \$mynetworks

# Brute-force / abuse limits (per client IP, per minute). The AUTH limit
# (see auth_rate_limit) counts every AUTH command, successful or not, and
# answers the ones over it with a 4xx error.
anvil_rate_time_unit = 60s
smtpd_client_auth_rate_limit = $auth_rate_limit
smtpd_client_connection_rate_limit = 60
smtpd_client_connection_count_limit = 20
smtpd_soft_error_limit = 3
smtpd_hard_error_limit = 5

# Recipients per message (see max_recipients). Extra recipients get
# "452 4.5.3 Error: too many recipients".
smtpd_recipient_limit = $max_recipients

# SASL authentication (Cyrus, sasldb). See /etc/postfix/sasl/smtpd.conf.
smtpd_sasl_auth_enable = yes
smtpd_sasl_type = cyrus
smtpd_sasl_path = smtpd
# Debian does not read /etc/postfix/sasl/smtpd.conf unless told to.
cyrus_sasl_config_path = /etc/postfix/sasl
smtpd_sasl_security_options = noanonymous
smtpd_sasl_tls_security_options = noanonymous
smtpd_sasl_authenticated_header = no
broken_sasl_auth_clients = yes
smtpd_tls_auth_only = $tls_auth_only

# Inbound TLS.
smtpd_tls_security_level = may
smtpd_tls_cert_file = $crt
smtpd_tls_key_file = $key
smtpd_tls_protocols = >=$tls_min_version
smtpd_tls_mandatory_protocols = >=$tls_min_version
# Postfix (3.6+) treats the "low" and "export" grades as "medium" and ignores
# tls_low_cipherlist, so "medium" is all there is. TLS 1.0/1.1 and SHA-1 still
# work: Postfix runs the server side at OpenSSL security level 0.
smtpd_tls_ciphers = medium
smtpd_tls_mandatory_ciphers = medium
smtpd_tls_exclude_ciphers = $tls_exclude_ciphers
smtpd_tls_mandatory_exclude_ciphers = $tls_exclude_ciphers
smtpd_tls_loglevel = 1
smtpd_tls_received_header = yes

$outbound_settings
EOF

############
# master.cf
############
# Remove every service that runs with root privileges (local, virtual and the
# pipe(8) based transports). A relay does not need them, and this leaves the
# master process as the only process running as root; every daemon that talks
# to the network or touches mail runs as the unprivileged "postfix" user.
mapfile -t root_services < <(postconf -M | awk '$4 == "n" && $1 != "postlog" { print $1 "/" $2 }')
if (( ${#root_services[@]} > 0 )); then
  log "removing root-privileged services: ${root_services[*]}"
  postconf -MX "${root_services[@]}"
fi

# No chroot (simplifies access to sasldb, DNS config, certificates).
postconf -F '*/*/chroot = n'

# Port 587: submission, STARTTLS mandatory, AUTH mandatory for relaying.
postconf -M submission/inet="submission inet n - n - - smtpd"
postconf -P "submission/inet/syslog_name=postfix/submission"
postconf -P "submission/inet/smtpd_tls_security_level=encrypt"
postconf -P "submission/inet/smtpd_tls_auth_only=yes"
postconf -P "submission/inet/smtpd_sasl_auth_enable=yes"
postconf -P "submission/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject"

# Port 465: SMTPS (implicit TLS, often called "SSL" in device settings).
postconf -M smtps/inet="smtps inet n - n - - smtpd"
postconf -P "smtps/inet/syslog_name=postfix/smtps"
postconf -P "smtps/inet/smtpd_tls_wrappermode=yes"
postconf -P "smtps/inet/smtpd_sasl_auth_enable=yes"
postconf -P "smtps/inet/smtpd_relay_restrictions=permit_sasl_authenticated,reject"

############
# SASL users (sasldb)
############
mkdir -p /etc/postfix/sasl
# DIGEST-MD5 (obsoleted by RFC 6331) and NTLM are deliberately not offered.
# CRAM-MD5 is kept for legacy devices.
# The database lives in a directory that the image creates as root:postfix
# with the setgid bit, so new files inherit group "postfix" without chown
# (and the container does not need CAP_CHOWN).
sasldb_dir=/etc/postfix/sasldb
sasldb=$sasldb_dir/sasldb2
[[ "$(stat -c '%G %A' "$sasldb_dir" 2>/dev/null)" == "postfix drwxr-s---" ]] \
  || die "$sasldb_dir must exist as root:postfix with mode 2750 (created in the Dockerfile)"

cat > /etc/postfix/sasl/smtpd.conf <<EOF
pwcheck_method: auxprop
auxprop_plugin: sasldb
sasldb_path: $sasldb
mech_list: PLAIN LOGIN CRAM-MD5
EOF

# Rebuild the database from scratch so removed users really disappear.
rm -f "$sasldb"
user_re='^[A-Za-z0-9._+-]+$'
configured_users=()
declare -A is_user=()
for entry in "${users[@]}"; do
  [[ -z "$entry" ]] && continue
  [[ "$entry" == *:* ]] || die "smtp user entry '${entry%%:*}' has no password (expected user:password)"
  _user=${entry%%:*}
  _pwd=${entry#*:}
  [[ "$_user" =~ $user_re ]] || die "invalid smtp user name '$_user' (allowed: letters, digits, . _ + -)"
  [[ -n "$_pwd" ]] || die "empty password for smtp user '$_user'"
  printf '%s\n' "$_pwd" | saslpasswd2 -f "$sasldb" -p -c -u "$maildomain" "$_user"
  _also=""
  for _r in "${extra_realms[@]}"; do
    printf '%s\n' "$_pwd" | saslpasswd2 -f "$sasldb" -p -c -u "$_r" "$_user"
    _also+=" ${_user}@${_r}"
  done
  configured_users+=("$_user")
  is_user[$_user]=1
  log "SASL user ${_user}@${maildomain} configured${_also:+, also as$_also}"
done
unset entry _pwd _also _r users
[[ -f "$sasldb" ]] || die "no SASL users were created"
# smtpd runs as "postfix" and only needs to read the database.
chmod 640 "$sasldb"
[[ "$(stat -c %G "$sasldb")" == postfix ]] || die "$sasldb is not group-owned by postfix"

############
# Sender address ownership
############
# sender_login: envelope sender (address or @domain) -> SASL logins that may
# use it. Each user owns user@maildomain; smtp_senders/smtp_sender_file add
# more. reject_sender_login_mismatch rejects a logged-in client whose MAIL FROM
# is not owned by its login. The null sender <> is rejected as well, because
# ownership checks do not apply to it.
if [[ "$restrict_senders" == yes ]]; then
  declare -A owners=()
  for u in "${configured_users[@]}"; do
    owners["${u,,}@${maildomain,,}"]+=" $u"
  done

  sender_re='^([A-Za-z0-9._%+=-]+)?@[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'
  for entry in "${sender_entries[@]}"; do
    entry="${entry//[[:space:]]/}"
    [[ -z "$entry" ]] && continue
    [[ "$entry" == *:* ]] || die "sender entry '$entry' must look like address:user or @domain:user"
    pattern=${entry%%:*}
    login=${entry#*:}
    # Accept "user" as well as "user@maildomain" and "user@<smtp_realms>".
    _r=${login##*@}
    if [[ "$login" == *@* && -n "$_r" && -n "${is_realm[${_r,,}]:-}" ]]; then login=${login%@*}; fi
    [[ "$pattern" =~ $sender_re ]] || die "invalid sender address or @domain '$pattern'"
    [[ -n "${is_user[$login]:-}" ]] || die "sender '$pattern' is assigned to unknown smtp user '$login'"
    owners["${pattern,,}"]+=" $login"
  done

  # Clients usually log in as user@maildomain; Cyrus also accepts plain "user"
  # (maildomain is the default realm), so both forms are listed as owners, and
  # user@<realm> for each of smtp_realms.
  : > /etc/postfix/sender_login
  mapfile -t patterns < <(printf '%s\n' "${!owners[@]}" | sort)
  for pattern in "${patterns[@]}"; do
    read -r -a plist <<< "${owners[$pattern]}"
    mapfile -t plist < <(printf '%s\n' "${plist[@]}" | sort -u)
    logins=""
    for u in "${plist[@]}"; do
      logins+="${logins:+, }$u@$maildomain, $u"
      for _r in "${extra_realms[@]}"; do logins+=", $u@$_r"; done
    done
    printf '%s\t%s\n' "$pattern" "$logins" >> /etc/postfix/sender_login
    log "sender $pattern allowed for: ${plist[*]}"
  done
  printf '<>\tREJECT null sender is not allowed\n' > /etc/postfix/sender_access
fi

############
# Relay host login
############
# The password table lives in a directory that the image creates as
# root:postfix with the setgid bit (like the sasldb), so the file is readable
# by the postfix group without chown.
rm -f "$relay_passwd"
if [[ -n "$relay_credentials" ]]; then
  [[ "$(stat -c '%G %A' "${relay_passwd%/*}" 2>/dev/null)" == "postfix drwxr-s---" ]] \
    || die "${relay_passwd%/*} must exist as root:postfix with mode 2750 (created in the Dockerfile)"
  (
    umask 027
    for k in "${relay_keys[@]}"; do printf '%s\n' "${k,,}"; done | sort -u \
      | while IFS= read -r k; do printf '%s\t%s\n' "$k" "$relay_credentials"; done > "$relay_passwd"
  )
  [[ "$(stat -c %G "$relay_passwd")" == postfix ]] || die "$relay_passwd is not group-owned by postfix"
fi
if [[ -n "$relayhost" ]]; then
  log "relaying all mail via $relayhost (TLS: $relay_tls${relay_credentials:+, login as ${relay_credentials%%:*}})"
fi
unset relay_credentials

############
# Run
############
postfix check
log "starting postfix (minimum TLS version $tls_min_version${tls_exclude_ciphers:+, excluded ciphers: $tls_exclude_ciphers}, max $max_recipients recipients per message, max $auth_rate_limit AUTH per minute)"
exec postfix start-fg
