#!/usr/bin/env bash
# DAT-623 live smoke: save -> list w/o password -> test -> one-click connect -> delete
# against a real Apache AGE server (apache/age:release_PG16_1.6.0 on :15432).
set -e
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" && cd "$ROOT" || true
PY="${AGEVIZ_PYTHON:-python3}"

VAULT=/tmp/ageviz-smoke-vault.json
KEY=$($PY -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())")
ARGON=$($PY -c "from argon2 import PasswordHasher; print(PasswordHasher().hash('loginpw'))")
rm -f "$VAULT"
$PY -c "import json,sys; json.dump({'users':[{'username':'smokeuser','password_hash':sys.argv[1]}]}, open(sys.argv[2],'w'))" \
  "$ARGON" /tmp/ageviz-smoke-users.json

AGEV_USERS_FILE=/tmp/ageviz-smoke-users.json \
AGEV_VAULT_FILE=$VAULT AGEV_VAULT_KEY=$KEY PORT=8901 \
  $PY -u app.py > /tmp/ageviz-smoke-server.log 2>&1 &
SRV=$!
trap "kill $SRV 2>/dev/null || true" EXIT
for i in $(seq 1 30); do curl -s localhost:8901/healthz >/dev/null 2>&1 && break; sleep 0.5; done
echo "== server up: $(curl -s localhost:8901/healthz)"

JAR=/tmp/ageviz-smoke-cookies.txt; rm -f $JAR
echo "== login: $(curl -s -c $JAR -X POST localhost:8901/api/login -d '{"username":"smokeuser","password":"loginpw"}' -H 'Content-Type: application/json')"

echo "== save profile:"
curl -s -b $JAR -X POST localhost:8901/api/connections -H 'Content-Type: application/json' -d \
  '{"name":"smoke-age","host":"127.0.0.1","port":15432,"database":"postgres","user":"postgres","password":"smokepw","graph":"smoke","notes":"live smoke DAT-623"}'
echo
echo "== list (must have NO password):"
curl -s -b $JAR localhost:8901/api/connections
echo
echo "== raw vault file contains no plaintext password/host/name:"
grep -c smokepw "$VAULT" && echo "FAIL: plaintext password on disk" || echo "OK: no plaintext password"
grep -c smoke-age "$VAULT" && echo "FAIL: plaintext name on disk" || echo "OK: no plaintext name"
echo "== decryptable with the key:"
$PY -c "
from cryptography.fernet import Fernet
import json
doc = json.loads(Fernet(b'$KEY').decrypt(open('$VAULT','rb').read()))
prof = doc['default']['smoke-age']
assert prof['host'] == '127.0.0.1' and prof['port'] == 15432
print('OK: vault decrypts; namespace', list(doc.keys()), '; password token len', len(prof['password']))"

echo "== test connection (real psycopg2 probe):"
curl -s -b $JAR -X POST localhost:8901/api/connections/smoke-age/test
echo
echo "== one-click connect config:"
curl -s -b $JAR -X POST localhost:8901/api/connections/smoke-age/connect
echo
echo "== one-click end-to-end: use returned config with /api/connect:"
curl -s -b $JAR -c $JAR -X POST localhost:8901/api/connect -H 'Content-Type: application/json' -d \
  '{"host":"127.0.0.1","port":15432,"database":"postgres","user":"postgres","password":"smokepw","graph":"smoke"}'
echo
echo "== run a query through the connected session:"
curl -s -b $JAR -X POST localhost:8901/api/query -H 'Content-Type: application/json' -d \
  '{"query":"MATCH (n) RETURN n LIMIT 5","mode":"cypher","graph":"smoke"}'
echo
echo "== update profile (no password sent -> kept):"
curl -s -b $JAR -X POST localhost:8901/api/connections -H 'Content-Type: application/json' -d \
  '{"name":"smoke-age","host":"127.0.0.1","port":15432,"database":"postgres","user":"postgres","graph":"smoke","notes":"updated"}'
echo
echo "== still connectable after password-less update:"
curl -s -b $JAR -X POST localhost:8901/api/connections/smoke-age/test
echo
echo "== delete:"
curl -s -b $JAR -X DELETE localhost:8901/api/connections/smoke-age
echo "  then list: $(curl -s -b $JAR localhost:8901/api/connections)"
echo "== anonymous access is refused:"
curl -s -o /dev/null -w '%{http_code}' localhost:8901/api/connections; echo
echo "== server log:"
cat /tmp/ageviz-smoke-server.log
