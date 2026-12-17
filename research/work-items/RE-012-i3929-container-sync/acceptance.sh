#!/bin/bash
# usage: acceptance.sh IMAGE DATA_DIR USER ROOT1 ROOT2   (DATA_DIR from seed.rs)
# Two image containers share the loopback of a third one that has no network.
set -euo pipefail
image=$1 data=$2 user=$3 root1=$4 root2=$5
p=hl115-sync-$$
cleanup() {
    docker rm -fv $p-net $p-seed $p-node >/dev/null 2>&1 || true
    docker volume rm $p-seed $p-node >/dev/null 2>&1 || true
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; docker logs $p-node 2>&1 | tail -20; exit 1; }

# The image has no HTTP client; bash opens the socket itself.
http() { # port method path body
    docker exec $p-net bash -c 'exec 3<>/dev/tcp/127.0.0.1/$0 || exit 1
        printf "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" "$1" "$2" "${#3}" "$3" >&3
        cat <&3' "$@" 2>/dev/null | tail -n 1
}
reaches() { # port height root
    local health=
    for _ in $(seq 100); do
        health=$(http "$1" GET /health "" || true)
        if [[ $health == *"\"height\":$2,"* ]]; then
            [[ $health == *"$3"* ]] || fail "height $2 has another root: $health"
            echo "port $1: height $2 root $3"; return
        fi
        sleep 0.1
    done
    fail "height $2 not reached: $health"
}
orders() { # port expected-oids
    local got
    got=$(http "$1" POST /info "{\"type\":\"openOrders\",\"user\":\"$user\"}" | grep -o '"oid":[0-9]*' | cut -d: -f2 | sort -n | xargs)
    [[ $got == "$2" ]] || fail "orders '$got', expected '$2'"
    echo "port $1: open order ids: $got"
}
run() { # name args...
    local name=$1; shift
    docker run -d --name $p-$name --network container:$p-net --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v $p-$name:/home/hluser/hl/data "$image" \
        --chain Testnet run-non-validator --serve-info --data-dir /home/hluser/hl/data "$@" >/dev/null
}

docker image inspect -f 'image {{.Id}} {{.Os}}/{{.Architecture}} user={{.Config.User}}' "$image"
docker run -d --name $p-net --network none --entrypoint sleep "$image" infinity >/dev/null
echo "interfaces: $(docker exec $p-net ls /sys/class/net | xargs)"
for name in seed node; do
    docker volume create $p-$name >/dev/null
    tar -C "$data/$name" --owner=10000 --group=10000 -cf - . |
        docker run --rm -i --network none -v $p-$name:/home/hluser/hl/data --entrypoint tar "$image" \
            -C /home/hluser/hl/data --no-overwrite-dir -xf -
done

echo "== follower starts before its peer"
run node --http-bind 127.0.0.1:3002 --loopback-peers 127.0.0.32
reaches 3002 1 "$root1"; orders 3002 "1 2"
docker exec $p-node id
echo "== seed starts: the follower fetches block 2 with the signed cancel"
run seed --http-bind 127.0.0.1:3001 --loopback-listen 127.0.0.32
reaches 3002 2 "$root2"; orders 3002 2
echo "== both killed; the follower restarts alone"
docker kill $p-seed $p-node >/dev/null
docker start $p-node >/dev/null
reaches 3002 2 "$root2"; orders 3002 2
echo "== negative control: one byte of every stored ledgers.bin changed"
docker kill $p-node >/dev/null
docker run --rm --network none -v $p-node:/home/hluser/hl/data --entrypoint bash "$image" -c '
    for f in /home/hluser/hl/data/checkpoint/*/ledgers.bin; do
        old=$(od -An -tu1 -j9 -N1 $f); printf "\\x$(printf %02x $((old ^ 1)))" | dd of=$f bs=1 seek=9 conv=notrunc status=none
    done'
docker start $p-node >/dev/null
code=$(timeout 20 docker wait $p-node) || fail "the node serves altered ledgers"
[[ $code == 4 ]] || fail "exit $code, expected 4"
docker logs $p-node 2>&1 | grep '^error:' | tail -1
echo "exit $code"
echo PASS
