#!/bin/bash
# usage: acceptance.sh IMAGE1 IMAGE2 SOURCE_COMMIT     (from the repository root)
# Compare two independently built hl-node images, then run the second one without a network.
# Under a minute; the captured node is not run.
set -euo pipefail
one=$1 two=$2 commit=$3
p=hl115-accept-$$
cleanup() { docker rm -fv $p >/dev/null 2>&1 || true; docker volume rm $p-data >/dev/null 2>&1 || true; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; docker logs $p 2>&1 | tail -20; exit 1; }
in_image() { docker run --rm --network none --entrypoint bash "$1" -c "$2"; }
http() { # method path body [declared length]
    docker exec $p bash -c 'exec 3<>/dev/tcp/127.0.0.1/3001 || exit 1
        printf "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" "$0" "$1" "$3" "$2" >&3
        cat <&3' "$1" "$2" "$3" "${4:-${#3}}"
}
show() { local label=$1; shift; echo "--- $label ---"; http "$@" | tr -d "\r"; echo; }
start() {
    docker run -d --name $p --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        -v $p-data:/home/hluser/hl/data "$two" >/dev/null
    ready
}
ready() { for _ in $(seq 100); do http GET /health "" 2>/dev/null | grep -q '"status":"ok"' && return; sleep 0.1; done; fail "not healthy"; }
root() { http GET /health "" | grep -o '"abciStateRoot":"[^"]*"'; }
expect() { # label code
    local code; code=$(timeout 20 docker wait $p); echo "$1: $code"; [[ $code == "$2" ]] || fail "$1: $code, expected $2"
}

echo "# RE-012-i3929-hl-node-docker-delivery acceptance run"
echo "source_commit=$commit"
echo "target_sha256=$(sha256sum artifacts/node/115/hl-node | cut -d' ' -f1)"
docker --version
for n in 1 2; do image=${!n}; docker image inspect -f "image_$n={{.Id}}" "$image"; done
hash() { in_image "$1" 'sha256sum /usr/local/bin/hl-node' | cut -d' ' -f1; }
notices() { in_image "$1" 'cd /usr/share/doc/hl-node && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum' | cut -d' ' -f1; }
h1=$(hash "$one") h2=$(hash "$two") n1=$(notices "$one") n2=$(notices "$two")
printf 'binary_sha256_1=%s\nbinary_sha256_2=%s\nnotices_sha256_1=%s\nnotices_sha256_2=%s\n' $h1 $h2 $n1 $n2
[[ $h1 == "$h2" ]] || fail "the binaries differ"; echo "Reproducible binary SHA-256 MATCH!"
[[ $n1 == "$n2" ]] || fail "the notices differ"; echo "Reproducible notices MATCH!"
docker image inspect -f 'platform={{.Os}}/{{.Architecture}} user={{.Config.User}}' "$two"
in_image "$two" 'id; hl-node --version'
echo "=== 1. Shared libraries ==="
in_image "$two" 'ldd /usr/local/bin/hl-node | sed "s/ (0x[0-9a-f]*)//" | sort; ! ldd /usr/local/bin/hl-node | grep "not found"' || fail "missing library"
echo "=== 2. Notices in /usr/share/doc/hl-node ==="
in_image "$two" 'cd /usr/share/doc/hl-node; [ -s LICENSE ] && echo notices_root_license=OK; echo "rust_stdlib_notices=$(find rust -type f | wc -l)"
    missing=0; while read -r c; do [ -n "$(find "${c##*/}" -type f -size +0 -print -quit)" ] || { echo "MISSING $c"; missing=$((missing+1)); }; done < PACKAGES
    echo "vendored_packages=$(wc -l < PACKAGES) missing=$missing"
    for f in librocksdb-sys-*/rocksdb/LICENSE.Apache librocksdb-sys-*/rocksdb/LICENSE.leveldb librocksdb-sys-*/snappy/COPYING librocksdb-sys-*/snappy/snappy-c.cc \
        librocksdb-sys-*/rocksdb/util/xxhash.cc librocksdb-sys-*/rocksdb/util/xxph3.h rocksdb-*/LICENSE bzip2-sys-*/bzip2-*/LICENSE libz-sys-*/src/zlib/LICENSE \
        lz4-sys-*/liblz4/lib/LICENSE zstd-sys-*/zstd/LICENSE zstd-sys-*/zstd/lib/dictBuilder/divsufsort.c openssl-0*/LICENSE openssl-sys-*/LICENSE-MIT \
        native-tls-*/LICENSE-MIT tokio-native-tls-*/LICENSE secp256k1-sys-*/depend/secp256k1/COPYING; do [ -s "$f" ] && echo "native notice: $f" || echo "NO NOTICE: $f"; done
    cat PACKAGES' | tee /tmp/$p.notices
! grep -q 'NO NOTICE\|^MISSING' /tmp/$p.notices || fail "notice missing"; rm /tmp/$p.notices
echo "=== 3. Boot #1: no network, read-only root file system, no capabilities ==="
docker volume create $p-data >/dev/null
start
echo "interfaces: $(docker exec $p ls /sys/class/net | xargs)"
show "GET /health" GET /health ""
for t in exchangeStatus spotMeta; do show "POST /info $t" POST /info "{\"type\":\"$t\"}"; done
u=0x1111111111111111111111111111111111111111
for t in extraAgents openOrders clearinghouseState; do show "POST /info $t" POST /info "{\"type\":\"$t\",\"user\":\"$u\"}"; done
show "POST /evm eth_chainId" POST /evm '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}'
show "POST /evm batch" POST /evm '[{"jsonrpc":"2.0","id":10,"method":"eth_chainId","params":[]},{"jsonrpc":"2.0","id":11,"method":"eth_blockNumber","params":[]}]'
show "POST /evm larger than 2 MiB" POST /evm "" 2097153
first=$(root)
mapfile -t probe < <(docker image inspect -f '{{range .Config.Healthcheck.Test}}{{println .}}{{end}}' "$two")
[[ ${probe[0]} == CMD ]] || fail "healthcheck probe: ${probe[*]}"
docker exec $p "${probe[@]:1}" || fail "healthcheck probe failed on running container"
echo "healthcheck_probe=OK"
for _ in $(seq 60); do docker exec $p test -s /home/hluser/hl/data/hyperliquid_data/visor_abci_state.json 2>/dev/null && break; sleep 0.1; done
show "POST /shutdown" POST /shutdown ""
expect "Container exit code after /shutdown" 0
docker logs $p
echo "=== 4. Boot #2: restart from the volume ==="
docker run --rm --network none -v $p-data:/d --entrypoint bash "$two" -c 'cd /d; ls checkpoint/*/ | xargs
    for shard in EvmState Exchange Rpc; do
        test -s "$shard/CURRENT" || { echo "MISSING ROCKSDB SHARD: $shard/CURRENT"; exit 1; }
        echo "rocksdb_shard=$shard files=$(ls "$shard" | grep -v "^LOG" | xargs)"
    done
    test -s hyperliquid_data/visor_abci_state.json && echo "visor_abci_state=OK" || { echo "MISSING visor_abci_state.json"; exit 1; }'
docker start $p >/dev/null; ready; [[ $(root) == "$first" ]] || fail "another state root"
http POST /shutdown "" >/dev/null; expect "Boot #2 restart exit code after /shutdown" 0
echo "=== 5. Boot #3: SIGKILL, then recovery ==="
docker start $p >/dev/null; ready; docker kill -s SIGKILL $p >/dev/null; expect "Container exit code after SIGKILL" 137
docker start $p >/dev/null; ready; [[ $(root) == "$first" ]] || fail "another state root"
echo "state after SIGKILL: $first"
http POST /shutdown "" >/dev/null; expect "Post-SIGKILL recovery exit code after /shutdown" 0
echo "=== 6. Negative control: corrupt lt_hashes.json ==="
docker run --rm --network none -v $p-data:/d --entrypoint bash "$two" -c 'for f in /d/checkpoint/*/lt_hashes.json; do echo "{corrupt" > $f; done'
docker start $p >/dev/null; expect "Negative control (corrupted lt_hashes.json) exit code" 4
docker logs $p 2>&1 | grep '^error:' | tail -1
echo REPRO_DOCKER_ACCEPTANCE_PASSED
