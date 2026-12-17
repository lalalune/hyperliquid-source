#!/bin/bash
set -euo pipefail
elf=artifacts/node/115/hl-node
s=src/node115-staking
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf" "$s"/src/{jailing,validator_lifecycle}.rs "$s"/tests/live_jailing.rs "$s"/Cargo.lock
rustc -V
cargo -V
objdump --version | head -1
readelf -wf "$elf" | grep -E 'pc=0+(3c3c260|3c35a10|3c377b0|3d3b020|37c1f00|368fa30|422e280|4224b30|3be6f50)\.\.'
readelf -rW "$elf" | grep -E '^0+(64e5be8|64e7f00|64e8d08) '
dump() {
    objdump -Mintel -dw --start-address=0x$1 --stop-address=0x$2 "$elf" | sed -nE '/^ [0-9a-f]+:/ { s/ <.*//; s/[[:space:]]+$//; p; }'
}
dump 3c3c260 3c3cfb1 | awk '
    ($1>="3c3c28d:" && $1<="3c3c2f6:") ||
    ($1>="3c3c3f3:" && $1<="3c3c42e:") ||
    ($1>="3c3c552:" && $1<="3c3c585:") ||
    ($1>="3c3c6d2:" && $1<="3c3c7cc:") ||
    ($1>="3c3c890:" && $1<="3c3c97b:") ||
    /3c3c48c:|3c3c626:|3c3cbcf:|3c3cbd4:/'
dump 3c35a10 3c35fdb | awk '
    ($1>="3c35d04:" && $1<="3c35df9:") ||
    ($1>="3c35f4f:" && $1<="3c35fc9:") || /64e5be8/'
dump 3c377b0 3c37ad7 | grep -E 'call|0x1e8'
dump 368fa30 369057e | grep -E '368ffa4:|369006c:|36900aa:|36900c5:'
dump 422e280 422e403 | awk '$1>="422e3b1:"'
cargo test --locked --offline --manifest-path "$s/Cargo.toml" -- --test-threads=1 2>&1 |
    grep -E '^test (result|two_voters|rotation_changes|votes_use|self_jail_uses)'
# Change only temporary copies. Demand an assertion failure, not a build error.
tmp=$(mktemp -d work/live-jail.XXXXXX)
mkdir "$tmp/crate"
cp -r "$s"/{Cargo.toml,Cargo.lock,src,tests} "$tmp/crate/"
for path in $(sed -n 's|.*path = "../\([^"]*\)".*|\1|p' "$s/Cargo.toml"); do
    ln -s "$PWD/src/$path" "$tmp/$path"
done
for change in guard signer quorum; do
    cp "$s"/src/{jailing,validator_lifecycle}.rs "$tmp/crate/src/"
    case "$change" in
        guard) sed -i 's/!self.permits_signer_change(owner)/self.permits_signer_change(owner)/' "$tmp/crate/src/validator_lifecycle.rs";;
        signer) sed -i 's/v.profile.signer == signer).then_some/*owner == signer).then_some/' "$tmp/crate/src/validator_lifecycle.rs";;
        quorum) sed -i 's/3 \* u128::from(s) > 2/3 * u128::from(s) >= 2/' "$tmp/crate/src/jailing.rs";;
    esac
    if cargo test --locked --offline --manifest-path "$tmp/crate/Cargo.toml" --test live_jailing -- --test-threads=1 >"$tmp/$change" 2>&1; then
        exit 1
    fi
    echo "$change mutation"
    grep '^test .* FAILED$' "$tmp/$change"
    grep '^test result: FAILED' "$tmp/$change"
done
