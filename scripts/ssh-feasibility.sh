#!/usr/bin/env bash
# Mission 03 feasibility: can we run sshd in a container, generate real auth.log entries,
# and enforce a network restriction with iptables (NET_ADMIN)?
set -uo pipefail

NET="ir-probe-net"
TARGET="ir-probe-ssh"
ATTACKER="ir-probe-att"

cleanup() { docker rm -f "$TARGET" "$ATTACKER" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

docker network create "$NET" >/dev/null

echo "--- 1. start sshd target (alpine, no build needed for the probe)"
docker run -d --rm --name "$TARGET" --network "$NET" --hostname ssh-target \
  -e USER_PASSWORD=LabPassw0rd! alpine:3.20 \
  sh -c 'apk add --no-cache openssh >/dev/null 2>&1;
         ssh-keygen -A >/dev/null 2>&1;
         adduser -D -s /bin/sh labadmin && echo "labadmin:LabPassw0rd!" | chpasswd;
         echo "PasswordAuthentication yes" >> /etc/ssh/sshd_config;
         echo "PermitRootLogin no" >> /etc/ssh/sshd_config;
         mkdir -p /var/log && touch /var/log/auth.log;
         /usr/sbin/sshd -D -e 2>&1 | tee -a /var/log/auth.log' >/dev/null

echo "--- 2. start attacker"
docker run -d --rm --name "$ATTACKER" --network "$NET" alpine:3.20 sleep 600 >/dev/null

printf 'waiting for sshd'
for _ in $(seq 1 45); do
  if docker exec "$ATTACKER" sh -c 'nc -z ssh-target 22' 2>/dev/null; then printf ' ready\n'; break; fi
  printf '.'; sleep 2
done

echo "--- 3. attacker: 5 failed logins (synthetic brute force)"
docker exec "$ATTACKER" sh -c 'apk add --no-cache openssh-client >/dev/null 2>&1;
  for i in 1 2 3 4 5; do
    sshpass -p wrong ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 labadmin@ssh-target true 2>/dev/null || \
    ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o PreferredAuthentications=password -o PubkeyAuthentication=no labadmin@ssh-target true 2>&1 | head -1
  done' 2>&1 | tail -3

echo "--- 4. successful login from attacker (the suspicious success)"
docker exec "$ATTACKER" sh -c 'apk add --no-cache sshpass >/dev/null 2>&1;
  sshpass -p "LabPassw0rd!" ssh -o StrictHostKeyChecking=no -o ConnectTimeout=3 labadmin@ssh-target "echo LOGIN_OK; whoami"' 2>&1 | tail -3

echo "--- 5. what landed in the target log?"
docker exec "$TARGET" sh -c 'wc -l /var/log/auth.log; tail -6 /var/log/auth.log' 2>&1

echo "--- 6. can we enforce an iptables rule (NET_ADMIN)?"
docker run --rm --network "$NET" --cap-add NET_ADMIN alpine:3.20 sh -c '
  apk add --no-cache iptables >/dev/null 2>&1
  iptables -A INPUT -p tcp --dport 22 -s 172.16.0.0/12 -j DROP && echo "IPTABLES_OK" || echo "IPTABLES_FAIL"' 2>&1 | tail -2

echo "--- 7. sshd AllowUsers alternative (config-level restriction)"
docker exec "$TARGET" sh -c 'grep -c AllowUsers /etc/ssh/sshd_config 2>/dev/null || echo "no AllowUsers yet"' 2>&1

echo "--- 8. sha256 evidence hashing inside container"
docker exec "$TARGET" sh -c 'sha256sum /var/log/auth.log' 2>&1
