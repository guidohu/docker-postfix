#!/bin/bash
#
# Smoke test for the postfix relay image.
#   usage: tests/smoke-test.sh [image]        (default image: docker-postfix:test)
# Requires: docker, swaks, openssl.

set -euo pipefail

image="${1:-docker-postfix:test}"
name="postfix-smoke-$$"
upstream="postfix-smoke-upstream-$$"   # relay host for the relayhost tests
network="postfix-smoke-$$"
domain="mail.example.test"
workdir=$(mktemp -d)
failures=0
report=""

# On GitHub Actions, also emit an error annotation (shown on the run page).
annotate() {  # title, text
  [[ "${GITHUB_ACTIONS:-}" == true ]] || return 0
  local text=$2
  text=${text//'%'/%25}; text=${text//$'\r'/%0D}; text=${text//$'\n'/%0A}
  echo "::error title=$1::$text"
}

cleanup() {
  local rc=$?
  if (( failures > 0 || rc != 0 )); then
    local logs
    logs=$(docker logs "$name" 2>&1 | tail -n 25 || true)
    echo "----- container logs -----"
    echo "$logs"
    annotate "Smoke test failures" "${report:-smoke test exited with code $rc}"
    annotate "Container logs (last 25 lines)" "${logs:-no logs}"
    if docker inspect "$upstream" >/dev/null 2>&1; then
      logs=$(docker logs "$upstream" 2>&1 | tail -n 25 || true)
      echo "----- upstream relay logs -----"
      echo "$logs"
      annotate "Upstream relay logs (last 25 lines)" "${logs:-no logs}"
    fi
  fi
  docker rm -f "$name" "$upstream" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$workdir"
}
trap cleanup EXIT

pass() { echo "PASS: $*"; }
fail() {  # summary, [details]
  echo "FAIL: $1"
  [[ -n "${2:-}" ]] && echo "$2"
  report+="FAIL: $1"$'\n'"${2:+$2$'\n'}"
  failures=$((failures + 1))
}

# Second user has a password containing ':' and ',' to test parsing.
cat > "$workdir/users" <<'EOF'
# comment line
alice:alice-secret

bob:b:o,b
EOF
chmod 644 "$workdir/users"

start_container() {  # [extra docker run args]
  docker run -d --name "$name" \
    -p 127.0.0.1:2525:25 -p 127.0.0.1:2465:465 -p 127.0.0.1:2587:587 \
    -e maildomain="$domain" \
    -e smtp_user_file=/run/secrets/smtp_users \
    -e smtp_senders="@example.org:alice,printer@other.test:bob@$domain,fax@other.test:bob@example.org" \
    -e smtp_realms="example.org, Example.org" \
    -v "$workdir/users:/run/secrets/smtp_users:ro" \
    --cap-drop ALL \
    --cap-add DAC_OVERRIDE --cap-add SETUID --cap-add SETGID \
    --security-opt no-new-privileges:true \
    "$@" "$image" >/dev/null
}
# The main checks log in about a dozen times a minute: raise the AUTH limit
# (default 5). The default is tested at the end.
start_container -e auth_rate_limit=50

wait_ready() {
  for _ in $(seq 1 60); do
    # shellcheck disable=SC2016  # $l must expand in the inner shell
    if banner=$(timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/2525; read -r -t 2 l <&3; echo "$l"' 2>/dev/null) \
       && [[ "$banner" == 220* ]]; then
      return 0
    fi
    if [[ "$(docker inspect -f '{{.State.Running}}' "$name")" != true ]]; then
      fail "container exited during start-up"; exit 1
    fi
    sleep 1
  done
  fail "postfix did not become ready within 60s"; exit 1
}

expect_ok() {  # description, swaks args...
  local desc=$1; shift
  if out=$(swaks --from "${from:-alice@$domain}" --to rcpt@example.com --quit-after RCPT "$@" 2>&1); then
    pass "$desc"
  else
    fail "$desc" "$(tail -n 15 <<< "$out")"
  fi
}

expect_fail() {  # description, expected output regex, swaks args...
  local desc=$1 pattern=$2; shift 2
  if out=$(swaks --from "${from:-alice@$domain}" --to rcpt@example.com --quit-after RCPT "$@" 2>&1); then
    fail "$desc (unexpectedly succeeded)" "$(tail -n 15 <<< "$out")"
  elif grep -Eq "$pattern" <<< "$out"; then
    pass "$desc"
  else
    fail "$desc (failed for an unexpected reason)" "$(tail -n 15 <<< "$out")"
  fi
}

tls_version() {  # port, openssl protocol flag, [extra s_client args]
  # Prints e.g. "New, TLSv1, Cipher is ECDHE-RSA-AES256-SHA" on success, nothing on failure.
  local port=$1 proto=$2; shift 2
  echo QUIT | timeout 10 openssl s_client -connect "127.0.0.1:$port" "$proto" \
    -cipher 'DEFAULT:@SECLEVEL=0' "$@" 2>&1 | grep -E '^New, ' | grep -v '(NONE)' | head -n1 || true
}

run_tests() {
  local auth_alice=(--auth LOGIN --auth-user "alice@$domain" --auth-password alice-secret)

  # --- authenticated relaying works on all ports
  expect_ok "587 STARTTLS + AUTH LOGIN relays" --server 127.0.0.1:2587 --tls "${auth_alice[@]}"
  expect_ok "465 implicit TLS + AUTH PLAIN relays" --server 127.0.0.1:2465 --tls-on-connect \
    --auth PLAIN --auth-user "alice@$domain" --auth-password alice-secret
  expect_ok "25 STARTTLS + AUTH relays" --server 127.0.0.1:2525 --tls "${auth_alice[@]}"
  from="bob@$domain" expect_ok "password with ':' and ',' from secret file works" \
    --server 127.0.0.1:2587 --tls --auth CRAM-MD5 --auth-user "bob@$domain" --auth-password 'b:o,b'

  # --- sender address ownership
  local auth_bob=(--auth LOGIN --auth-user "bob@$domain" --auth-password 'b:o,b')
  from="anything@example.org" expect_ok "alice may send as @example.org (domain permission)" \
    --server 127.0.0.1:2587 --tls "${auth_alice[@]}"
  from="printer@other.test" expect_ok "bob may send as printer@other.test (address permission)" \
    --server 127.0.0.1:2587 --tls "${auth_bob[@]}"
  from="bob@$domain" expect_fail "alice may not send as bob@$domain" 'not owned by user' \
    --server 127.0.0.1:2587 --tls "${auth_alice[@]}"
  from="printer@other.test" expect_fail "alice may not send as printer@other.test" 'not owned by user' \
    --server 127.0.0.1:2587 --tls "${auth_alice[@]}"
  from="ceo@example.com" expect_fail "alice may not send as an unlisted address" 'not owned by user' \
    --server 127.0.0.1:2465 --tls-on-connect "${auth_alice[@]}"
  from="<>" expect_fail "null sender is refused" 'Sender address rejected|null sender' \
    --server 127.0.0.1:2587 --tls "${auth_alice[@]}"

  # --- extra realm (smtp_realms=example.org): the same users, the same senders
  local auth_alice_realm=(--auth LOGIN --auth-user "alice@example.org" --auth-password alice-secret)
  expect_ok "login as alice@example.org (smtp_realms) relays" \
    --server 127.0.0.1:2587 --tls "${auth_alice_realm[@]}"
  from="anything@example.org" expect_ok "alice@example.org keeps alice's domain permission" \
    --server 127.0.0.1:2465 --tls-on-connect --auth PLAIN --auth-user "alice@example.org" --auth-password alice-secret
  from="fax@other.test" expect_ok "bob@example.org: CRAM-MD5, sender granted to bob@example.org" \
    --server 127.0.0.1:2587 --tls --auth CRAM-MD5 --auth-user "bob@example.org" --auth-password 'b:o,b'
  from="fax@other.test" expect_ok "bob@$domain may use a sender granted to bob@example.org" \
    --server 127.0.0.1:2587 --tls "${auth_bob[@]}"
  from="printer@other.test" expect_fail "alice@example.org may not send as bob's address" 'not owned by user' \
    --server 127.0.0.1:2587 --tls "${auth_alice_realm[@]}"
  expect_fail "login in a realm not in smtp_realms is refused" '535' --server 127.0.0.1:2587 --tls \
    --auth LOGIN --auth-user "alice@other.test" --auth-password alice-secret

  # --- everything else is refused
  from="nobody@nowhere.test" expect_fail "25 unauthenticated relay is refused" 'Relay access denied' \
    --server 127.0.0.1:2525
  from="nobody@nowhere.test" expect_fail "587 unauthenticated relay is refused" \
    '5\.7\.1|Relay access denied|Access denied' --server 127.0.0.1:2587 --tls
  expect_fail "wrong password is refused" '535' --server 127.0.0.1:2587 --tls \
    --auth LOGIN --auth-user "alice@$domain" --auth-password wrong
  expect_fail "AUTH is not offered on 25 without TLS" 'did not advertise' \
    --server 127.0.0.1:2525 "${auth_alice[@]}"
  expect_fail "587 refuses MAIL without STARTTLS" '530|STARTTLS' --server 127.0.0.1:2587

  # --- only the intended SASL mechanisms are advertised
  local mechs
  mechs=$(swaks --server 127.0.0.1:2587 --tls --quit-after EHLO 2>&1 | grep -E '250[- ]AUTH ' | tail -n1 || true)
  if [[ "$mechs" == *PLAIN* && "$mechs" == *LOGIN* && "$mechs" == *CRAM-MD5* \
        && "$mechs" != *DIGEST* && "$mechs" != *NTLM* ]]; then
    pass "advertised mechanisms: ${mechs##*AUTH }"
  else
    fail "unexpected AUTH mechanisms: '$mechs'"
  fi

  # --- recipients per message (default max_recipients=2)
  local out
  if out=$(swaks --server 127.0.0.1:2587 --tls "${auth_alice[@]}" --from "alice@$domain" \
             --to r1@example.com,r2@example.com --quit-after RCPT 2>&1) \
     && ! grep -q '4\.5\.3' <<< "$out"; then
    pass "2 recipients per message accepted"
  else
    fail "2 recipients per message not accepted" "$(tail -n 15 <<< "$out")"
  fi
  out=$(swaks --server 127.0.0.1:2587 --tls "${auth_alice[@]}" --from "alice@$domain" \
          --to r1@example.com,r2@example.com,r3@example.com --quit-after RCPT 2>&1 || true)
  if grep -q '452 4\.5\.3 .*too many recipients' <<< "$out"; then
    pass "3rd recipient refused (452 too many recipients)"
  else
    fail "3rd recipient was not refused" "$(tail -n 15 <<< "$out")"
  fi
}

wait_ready
run_tests

# --- legacy TLS versions are accepted
for proto in -tls1 -tls1_1 -tls1_2 -tls1_3; do
  v=$(tls_version 2465 "$proto")
  if [[ -n "$v" ]]; then pass "465 accepts $proto ($v)"; else fail "465 rejects $proto"; fi
done
v=$(tls_version 2587 -tls1 -starttls smtp)
if [[ -n "$v" ]]; then pass "587 STARTTLS accepts TLS 1.0 ($v)"; else fail "587 STARTTLS rejects TLS 1.0"; fi

# --- only the master process runs as root
root_procs=$(docker top "$name" -eo pid,uid,comm | awk 'NR > 1 && $2 == 0 { print $3 }' | sort -u | tr '\n' ' ')
if [[ "$root_procs" == "master " ]]; then
  pass "only 'master' runs as root"
else
  fail "processes running as root: $root_procs"
fi

# --- master holds exactly DAC_OVERRIDE (bit 1), SETGID (6), SETUID (7) = 0xc2
capeff=$(docker exec "$name" awk '/^CapEff:/ { print $2 }' /proc/1/status)
if [[ "$capeff" == 00000000000000c2 ]]; then
  pass "master capabilities: DAC_OVERRIDE, SETGID, SETUID only (CapEff=$capeff)"
else
  fail "unexpected master capabilities: CapEff=$capeff"
fi

# --- recipient limit is applied from max_recipients (default 2)
limit=$(docker exec "$name" postconf -h smtpd_recipient_limit)
if [[ "$limit" == 2 ]]; then pass "smtpd_recipient_limit=2"; else fail "smtpd_recipient_limit=$limit"; fi
limit=$(docker exec "$name" postconf -h smtpd_client_auth_rate_limit)
if [[ "$limit" == 50 ]]; then pass "smtpd_client_auth_rate_limit=50 (from auth_rate_limit)"; else fail "smtpd_client_auth_rate_limit=$limit"; fi
docker top "$name" -eo pid,uid,user,comm

# --- configuration survives a restart (entrypoint is idempotent)
docker restart "$name" >/dev/null
wait_ready
expect_ok "after restart: 587 STARTTLS + AUTH relays" --server 127.0.0.1:2587 --tls \
  --auth LOGIN --auth-user "alice@$domain" --auth-password alice-secret
if [[ "$(docker exec "$name" grep -c '^mech_list' /etc/postfix/sasl/smtpd.conf)" == 1 ]]; then
  pass "after restart: no duplicated config"
else
  fail "after restart: config duplicated"
fi

# --- auth_rate_limit (default 5): AUTH commands over the limit are refused
# (per client IP, per port, per minute). A fresh container starts with empty
# counters.
docker rm -f "$name" >/dev/null
start_container
wait_ready
limit=$(docker exec "$name" postconf -h smtpd_client_auth_rate_limit)
if [[ "$limit" == 5 ]]; then pass "smtpd_client_auth_rate_limit=5 (default)"; else fail "smtpd_client_auth_rate_limit=$limit"; fi
expect_fail "auth limit: 1st AUTH (wrong password) refused" '535' \
  --server 127.0.0.1:2587 --tls --auth LOGIN --auth-user "alice@$domain" --auth-password wrong
for n in 2 3 4 5; do
  expect_ok "auth limit: AUTH $n of 5 accepted" --server 127.0.0.1:2587 --tls \
    --auth LOGIN --auth-user "alice@$domain" --auth-password alice-secret
done
expect_fail "auth limit: 6th AUTH refused, even with the right password" \
  '4[0-9][0-9][ -]4\.7\.[0-9]' --server 127.0.0.1:2587 --tls \
  --auth LOGIN --auth-user "alice@$domain" --auth-password alice-secret
if docker logs "$name" 2>&1 | grep -qi 'rate limit exceeded'; then
  pass "auth rate limit is logged"
else
  fail "auth rate limit not logged" "$(docker logs "$name" 2>&1 | tail -n 10)"
fi
docker rm -f "$name" >/dev/null

# --- relayhost: all mail goes through an upstream relay (here: a second
# instance of this image), with STARTTLS or implicit TLS and SMTP AUTH.
printf 'relay:relay-secret\n' > "$workdir/upstream_users"
printf '# login for the upstream relay\nrelay@upstream.test:relay-secret\n' > "$workdir/relay_auth"
chmod 644 "$workdir/upstream_users" "$workdir/relay_auth"
relay_args=(-e relay_user_file=/run/secrets/relay_auth -v "$workdir/relay_auth:/run/secrets/relay_auth:ro")

expect_startup_error() {  # description, expected output regex, docker run args...
  local desc=$1 pattern=$2 out rc=0; shift 2
  out=$(timeout 60 docker run --name "$name" \
          -e maildomain="$domain" -e smtp_user_file=/run/secrets/smtp_users \
          -v "$workdir/users:/run/secrets/smtp_users:ro" "$@" "$image" 2>&1) || rc=$?
  docker rm -f "$name" >/dev/null 2>&1 || true
  if (( rc == 0 || rc == 124 )); then
    fail "$desc (container started)" "$(tail -n 5 <<< "$out")"
  elif grep -Eq "$pattern" <<< "$out"; then
    pass "$desc"
  else
    fail "$desc (failed for an unexpected reason)" "$(tail -n 5 <<< "$out")"
  fi
}
expect_startup_error "relayhost: invalid entry is refused" 'invalid relayhost entry' \
  -e relayhost='[upstream]:587, bad!host'
expect_startup_error "relayhost: port 465 mixed with 587 is refused" 'mixes port 465' \
  -e relayhost='[a.test]:465, [b.test]:587'
expect_startup_error "relayhost: password without TLS is refused" 'unencrypted' \
  -e relayhost='[upstream]:587' -e relay_tls=none "${relay_args[@]}"
expect_startup_error "relay_tls without relayhost is refused" 'need relayhost' -e relay_tls=encrypt
expect_startup_error "smtp_realms: invalid domain is refused" 'smtp_realms' -e smtp_realms='example.org,not a domain'

wait_log() {  # container, regex: wait up to 45s for a matching log line
  for _ in $(seq 1 45); do
    docker logs "$1" 2>&1 | grep -Eq "$2" && return 0
    sleep 1
  done
  return 1
}
check_log() {  # description, container, regex
  if wait_log "$2" "$3"; then pass "$1"; else fail "$1" "$(docker logs "$2" 2>&1 | tail -n 10)"; fi
}
send_mail() {  # description: a complete message from alice via port 587
  local out
  if out=$(swaks --server 127.0.0.1:2587 --tls --auth LOGIN --auth-user "alice@$domain" \
             --auth-password alice-secret --from "alice@$domain" --to rcpt@example.com \
             --header "Subject: $1" 2>&1); then
    pass "$1: message accepted"
  else
    fail "$1: message not accepted" "$(tail -n 15 <<< "$out")"
  fi
}

docker network create "$network" >/dev/null
docker run -d --name "$upstream" --network "$network" --network-alias upstream \
  -e maildomain=upstream.test -e smtp_user_file=/run/secrets/smtp_users \
  -e restrict_senders=no -e auth_rate_limit=50 \
  -v "$workdir/upstream_users:/run/secrets/smtp_users:ro" \
  --cap-drop ALL --cap-add DAC_OVERRIDE --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges:true "$image" >/dev/null
upstream_ready=no
for _ in $(seq 1 60); do
  # shellcheck disable=SC2016  # $l must expand in the inner shell
  if banner=$(docker exec "$upstream" timeout 3 bash -c \
        'exec 3<>/dev/tcp/127.0.0.1/587; read -r -t 2 l <&3; echo "$l"' 2>/dev/null) \
     && [[ "$banner" == 220* ]]; then
    upstream_ready=yes; break
  fi
  sleep 1
done
[[ "$upstream_ready" == yes ]] || { fail "upstream relay did not become ready within 60s"; exit 1; }

# A list of relay hosts: the first refuses connections, so the mail must go
# to the second one (STARTTLS on 587, with login).
start_container --network "$network" -e relayhost='[127.0.0.1]:2,[upstream]:587' "${relay_args[@]}"
wait_ready
v=$(docker exec "$name" postconf -h relayhost smtp_tls_security_level smtp_tls_wrappermode | tr '\n' ' ')
if [[ "$v" == "[127.0.0.1]:2, [upstream]:587 encrypt no " ]]; then
  pass "relayhost=[127.0.0.1]:2, [upstream]:587 with relay_tls=encrypt (default)"
else
  fail "unexpected relay settings: $v"
fi
v=$(docker exec "$name" stat -c '%U:%G %a' /etc/postfix/relay/passwd)
if [[ "$v" == "root:postfix 640" ]]; then pass "relay password table is root:postfix 640"; else fail "relay password table: $v"; fi
if docker exec "$name" grep -rq relay-secret /etc/postfix/main.cf /etc/postfix/master.cf; then
  fail "relay password appears in main.cf or master.cf"
else
  pass "relay password is not in main.cf or master.cf"
fi
send_mail "relay via 587"
check_log "relay via 587: delivered to the second relay host" "$name" \
  'relay=upstream\[[^]]*\]:587,.*status=sent'
check_log "relay via 587: TLS 1.2+ towards the relay host" "$name" \
  'TLS connection established to upstream\[[^]]*\]:587: TLSv1\.[23]'
check_log "relay via 587: upstream received it with login relay@upstream.test" "$upstream" \
  'postfix/submission/smtpd.*sasl_username=relay@upstream\.test'
docker rm -f "$name" >/dev/null

# Implicit TLS on port 465.
start_container --network "$network" -e relayhost='[upstream]:465' "${relay_args[@]}"
wait_ready
v=$(docker exec "$name" postconf -h smtp_tls_wrappermode)
if [[ "$v" == yes ]]; then pass "relayhost port 465: smtp_tls_wrappermode=yes"; else fail "smtp_tls_wrappermode=$v"; fi
send_mail "relay via 465"
check_log "relay via 465: delivered to the relay host" "$name" \
  'relay=upstream\[[^]]*\]:465,.*status=sent'
check_log "relay via 465: upstream received it with login relay@upstream.test" "$upstream" \
  'postfix/smtps/smtpd.*sasl_username=relay@upstream\.test'

echo
if (( failures > 0 )); then
  echo "$failures check(s) failed"
  exit 1
fi
echo "all checks passed"
