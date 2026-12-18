#!/usr/bin/env bash
# Apply only the two version changes to an independent copy of the locked client.
set -eu
r=research/work-items/RE-002-i3929-elf-tracing
src="work/$2"
mkdir "$src"
cp -r "work/$1"/{Cargo.toml,Cargo.lock,src,hyper-fork,hyper-tls-fork} "$src/"
(
    cd "$src"
    cargo +1.95.0 update --offline -p futures-channel --precise 0.3.31
    cargo +1.95.0 update --offline -p futures-core --precise 0.3.31
)
bash "$r-value/build.sh" "$2" "$3"
