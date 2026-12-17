#!/bin/bash
# Two nodes in one network namespace that has loopback only.
I=hl-node115:offline; A=hl115-sync-a; B=hl115-sync-b
N="--chain Testnet run-non-validator --data-dir /home/hluser/hl/data"
health() { for _ in $(seq 60); do s=$(docker inspect -f '{{.State.Health.Status}}' "$1"); [ "$s" = starting ] || break; sleep 1; done; echo "$1 health=$s"; }
get() { docker exec "$1" /bin/bash -c "exec 3<>/dev/tcp/127.0.0.1/$2; printf 'GET /health HTTP/1.1\r\n\r\n' >&3; cat <&3" | tail -n1 | cut -c1-190; echo; }
docker rm -f $A $B >/dev/null 2>&1; docker volume rm $A $B >/dev/null 2>&1
docker volume create $A >/dev/null; docker volume create $B >/dev/null
docker create --name hl115-sync-fill -v $A:/home/hluser/hl/data $I >/dev/null
tar -C "$1" --owner=10000 --group=10000 -cf - . | docker cp -a - hl115-sync-fill:/home/hluser/hl/data; docker rm hl115-sync-fill >/dev/null
docker run -d --name $A --network none --health-interval 2s -v $A:/home/hluser/hl/data $I $N --http-bind 127.0.0.1:3001 --loopback-listen 127.0.0.2 >/dev/null
health $A; docker exec $A cat /proc/net/dev | tail -n +3
docker run -d --name $B --network container:$A --no-healthcheck -v $B:/home/hluser/hl/data $I $N --http-bind 127.0.0.1:3002 --loopback-peers 127.0.0.2 >/dev/null
sleep 8; get $A 3001; get $B 3002
echo "restart the follower"; docker stop $B >/dev/null; docker inspect -f 'exit={{.State.ExitCode}}' $B; docker start $B >/dev/null; sleep 4; get $B 3002; docker logs $B 2>&1
docker rm -f $A $B >/dev/null; docker volume rm $A $B >/dev/null
docker image inspect -f 'image {{.Id}}' $I
