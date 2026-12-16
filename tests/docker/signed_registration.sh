#!/usr/bin/env bash
# Run in a clean CI checkout on an isolated Linux runner. No production config.
set -euo pipefail
image=${1:?need the locally built image}
export PAIR_ROOT
PAIR_ROOT=$(mktemp -d)
id_container=
relay_container=
fixture=tests/docker/mdesk_client.inc
test_target=tests/mdesk_pair.rs
if [[ -e $fixture || -e $test_target ]]; then
    echo 'Use a fresh checkout for the Docker integration test.' >&2
    exit 1
fi
cleanup() {
    if [[ -n $id_container ]]; then docker rm -f "$id_container" >/dev/null || true; fi
    if [[ -n $relay_container ]]; then docker rm -f "$relay_container" >/dev/null || true; fi
    rm -f "$fixture" "$test_target" "$PAIR_ROOT/id_ed25519.pub"
    rmdir "$PAIR_ROOT"
}
trap cleanup EXIT

# Test the shipping client implementation. Check the pinned file before compiling it.
rev=d05bf4be5a2d5fa4d4d08145bd7942775ca14536
curl --proto '=https' --fail --silent --show-error --retry 3 --max-time 60 \
    "https://raw.githubusercontent.com/MAXHONG/mdesk/$rev/src/mdesk_registration.rs" -o "$fixture"
echo "51fc27b71b6157afc64dae37a8b9b4ee79f15373ff2e0fb01c9ccdfe05c3cf5d  $fixture" | sha256sum -c -
cp tests/docker/signed_registration.rs "$test_target"
cargo test --locked -p hbbs --test mdesk_pair --no-run

opts=(--pull never -d --read-only --cap-drop ALL --security-opt no-new-privileges
      --tmpfs /root:rw,nosuid,noexec,size=32m)
export PAIR_PORT=23116 PAIR_RELAY_PORT=23117
id_container=$(docker run "${opts[@]}" -p 127.0.0.1:23116:23116/tcp \
    -e TCP_REGISTRATION=Y -e MDESK_SIGNED_ENROLLMENT=Y \
    "$image" hbbs -b 0.0.0.0 -p 23116 -r 127.0.0.1:23117 -k -)
for _ in {1..50}; do
    if docker exec "$id_container" test -s /root/id_ed25519.pub; then break; fi
    sleep .2
done
docker exec "$id_container" cat /root/id_ed25519.pub > "$PAIR_ROOT/id_ed25519.pub"
test -s "$PAIR_ROOT/id_ed25519.pub"
relay_container=$(docker run "${opts[@]}" -p 127.0.0.1:23117:23117/tcp \
    "$image" hbbr -b 0.0.0.0 -p 23117 -k "$(cat "$PAIR_ROOT/id_ed25519.pub")")
sleep 2
timeout 90 cargo test --locked -p hbbs --test mdesk_pair -- --nocapture
test "$(docker inspect "$id_container" --format '{{.State.Running}}')" = true
