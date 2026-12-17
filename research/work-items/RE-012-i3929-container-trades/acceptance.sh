#!/bin/bash
# usage: acceptance.sh IMAGE DATA_DIR   (DATA_DIR from seed.rs)
# Two image containers share the loopback of a third one that has no network.
set -euo pipefail
image=$1 data=$2
user=$(<"$data/user")
p=hl115-trades-$$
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
reaches() { # port height
    local health= root
    root=$(<"$data/root$2")
    for _ in $(seq 100); do
        health=$(http "$1" GET /health "" || true)
        if [[ $health == *"\"height\":$2,"* ]]; then
            [[ $health == *"$root"* ]] || fail "height $2 has another root: $health"
            echo "port $1: height $2 root $root"; return
        fi
        sleep 0.1
    done
    fail "height $2 not reached: $health"
}
state() { # port height
    local got
    got=$(http "$1" POST /info "{\"type\":\"clearinghouseState\",\"user\":\"$user\"}")
    [[ $got == "$(<"$data/state$2.json")" ]] || fail "state at height $2: $got"
    echo "port $1: clearinghouseState of height $2: $(grep -oE '"(accountValue|withdrawable|szi|liquidationPx|allTime)":"[^"]*"' <<<"$got" | sort -u | xargs)"
}
run() { # name args...
    local name=$1; shift
    docker run -d --name $p-$name --network container:$p-net --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v $p-$name:/home/hluser/hl/data "$image" \
        --chain Testnet run-non-validator --serve-info --data-dir /home/hluser/hl/data "$@" >/dev/null
}
status() { docker inspect -f '{{.State.Health.Status}}' $p-seed; }

docker image inspect -f 'image {{.Id}} {{.Os}}/{{.Architecture}} user={{.Config.User}}' "$image"
docker run -d --name $p-net --network none --entrypoint sleep "$image" infinity >/dev/null
echo "interfaces: $(docker exec $p-net ls /sys/class/net | xargs)"
for name in seed node; do
    docker volume create $p-$name >/dev/null
    tar -C "$data/$name" --owner=10000 --group=10000 -cf - . |
        docker run --rm -i --network none -v $p-$name:/home/hluser/hl/data --entrypoint tar "$image" \
            -C /home/hluser/hl/data --no-overwrite-dir -xf -
done

echo "== the follower has an offer and no position"
run node --http-bind 127.0.0.1:3002 --loopback-peers 127.0.0.32
reaches 3002 1; state 3002 1
docker exec $p-node id
echo "== seed starts: the follower executes a trade, and an hour later funding"
run seed --http-bind 127.0.0.1:3001 --loopback-listen 127.0.0.32
reaches 3002 4; state 3002 4
echo "== both killed; the follower restarts alone"
docker kill $p-seed $p-node >/dev/null
docker start $p-node >/dev/null
reaches 3002 4; state 3002 4

echo "== HEALTHCHECK of the image, which asks port 3001"
docker start $p-seed >/dev/null
for _ in $(seq 60); do [[ $(status) == starting ]] || break; sleep 1; done
[[ $(status) == healthy ]] || fail "health: $(status)"
echo "seed: $(status)"
mapfile -t probe < <(docker image inspect -f '{{range .Config.Healthcheck.Test}}{{println .}}{{end}}' "$image" | sed '/^$/d')
[[ ${probe[0]} == CMD ]] || fail "probe: ${probe[*]}"
docker exec $p-node "${probe[@]:1}" || fail "the probe fails while port 3001 answers"
docker kill $p-seed >/dev/null
if docker exec $p-node "${probe[@]:1}" 2>/dev/null; then fail "the probe passes without a server"; fi
echo "the probe passes with a server on port 3001 and fails without"

echo "== negative control: one byte of every stored ledgers.bin changed"
docker kill $p-node >/dev/null
docker run --rm --network none -v $p-node:/home/hluser/hl/data --entrypoint bash "$image" -c '
    for f in /home/hluser/hl/data/checkpoint/*/ledgers.bin; do
        at=$(($(stat -c %s $f) - 9)); old=$(od -An -tu1 -j$at -N1 $f)
        printf "\\x$(printf %02x $((old ^ 1)))" | dd of=$f bs=1 seek=$at conv=notrunc status=none
    done'
docker start $p-node >/dev/null
code=$(timeout 20 docker wait $p-node) || fail "the node serves altered ledgers"
[[ $code == 4 ]] || fail "exit $code, expected 4"
docker logs $p-node 2>&1 | grep '^error:' | tail -1
echo "exit $code"
echo PASS
