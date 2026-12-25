#!/bin/bash
# Offline acceptance of two hl-node images built from src/hl-node/Dockerfile.
# Usage (repository root): container-acceptance.sh <image-1> <image-2>
# Every container runs with --network=none; requests go over loopback inside it.
set -euo pipefail
img1=${1:?image 1}; img2=${2:?image 2}
name=hl115-rr07-runtime; vol=hl115-rr07-data
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; docker volume rm -f "$vol" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

echo "target_sha256=$(sha256sum artifacts/node/115/hl-node | cut -d' ' -f1)"
echo "docker_version=$(docker version --format '{{.Server.Version}}')"
sums=()
for img in "$img1" "$img2"; do
    id=$(docker image inspect --format '{{.Id}}' "$img")
    sum=$(docker run --rm --network=none --entrypoint sha256sum "$img" /usr/local/bin/hl-node | cut -d' ' -f1)
    echo "image=$id binary_sha256=$sum"
    sums+=("$sum")
done
[ "${sums[0]}" = "${sums[1]}" ] || { echo "binary mismatch"; exit 1; }
echo "REPRODUCIBLE_BINARY_MATCH"

run() { docker run --rm --network=none --entrypoint /bin/bash "$img1" -c "$1"; }
echo "=== identity and linkage ==="
run 'id; readelf -d /usr/local/bin/hl-node 2>/dev/null | grep NEEDED || true; ldd /usr/local/bin/hl-node | sed "s/ (0x[0-9a-f]*)//"'
run 'ldd /usr/local/bin/hl-node | grep -q "not found"' && { echo "unresolved library"; exit 1; } || echo "ldd_unresolved=0"

echo "=== notices ==="
run '
set -eu
d=/usr/share/doc/hl-node
test -s $d/LICENSE && echo notices_root_license=OK
echo rust_stdlib_notices=$(ls $d/rust | wc -l)
missing=0; n=0
while IFS= read -r p; do n=$((n+1)); b=${p##*/}; [ -n "$(ls -A "$d/$b" 2>/dev/null)" ] || { echo "missing $p"; missing=$((missing+1)); }; done < $d/PACKAGES
echo vendored_packages=$n missing=$missing
for want in rocksdb-0.21.0 librocksdb-sys-0.11.0+8.1.1 bzip2-sys-0.1.13+1.0.8 libz-sys-1.1.33 lz4-sys-1.11.1+lz4-1.10.0 zstd-sys-2.2.0+zstd.1.6.0 openssl-0.10.73 openssl-sys-0.9.109 native-tls-0.2.12 tokio-native-tls-0.3.1; do
    grep -q "/$want\$" $d/PACKAGES && echo "notice $want=OK" || { echo "notice $want=MISSING"; missing=$((missing+1)); }
done
[ $missing -eq 0 ]'

# One HTTP/1.1 request over loopback inside the running container.
req() { # method path [body]
    docker exec -i "$name" /bin/bash -c '
        exec 3<>/dev/tcp/127.0.0.1/3001
        printf "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" "$0" "$1" "${#2}" "$2" >&3
        timeout 10 cat <&3' "$1" "$2" "${3:-}" | tr -d '\r' | sed -n '1p;$p'
    echo
}
wait_health() {
    for _ in $(seq 1 60); do
        docker exec "$name" /bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/3001' 2>/dev/null && return 0
        sleep 1
    done
    docker logs "$name"; return 1
}
boot() { docker run -d --name "$name" --network=none -v "$vol":/home/hluser/hl/data "$img1" >/dev/null; wait_health; }
stop_clean() { req POST /shutdown; echo "exit=$(docker wait "$name")"; docker rm "$name" >/dev/null; }

echo "=== boot 1: clean volume ==="
boot
req GET /health
req POST /info '{"type":"exchangeStatus"}'
req POST /info '{"type":"spotMeta"}'
req POST /evm '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
req POST /evm '[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":2,"method":"eth_blockNumber","params":[]}]'
stop_clean

echo "=== boot 2: clean restart, native RocksDB layout ==="
docker run --rm --network=none -v "$vol":/d --entrypoint /bin/bash "$img1" -c 'cd /d && find . -name CURRENT -o -name "OPTIONS-*" -o -name default.kv | LC_ALL=C sort'
boot
req GET /health
stop_clean

echo "=== boot 3: SIGKILL and recovery ==="
boot
docker kill -s SIGKILL "$name" >/dev/null
echo "sigkill_exit=$(docker wait "$name")"
docker rm "$name" >/dev/null
boot
req GET /health
stop_clean

echo "=== negative control: corrupt checkpoint ==="
docker run --rm --network=none -v "$vol":/d --entrypoint /bin/bash "$img1" -c 'f=$(find /d -name lt_hashes.json | head -1); test -n "$f"; printf "{corrupt" > "$f"; echo corrupted=${f#/d/}'
set +e
docker run --name "$name" --network=none -v "$vol":/home/hluser/hl/data "$img1" 2>&1 | tail -2
code=$(docker wait "$name")
set -e
echo "corrupt_checkpoint_exit=$code"
[ "$code" = 4 ]
echo CONTAINER_ACCEPTANCE_PASSED
