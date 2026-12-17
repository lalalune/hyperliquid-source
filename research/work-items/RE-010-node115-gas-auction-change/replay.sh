set -eu
p=research/work-items/RE-010-node115-gas-auction-change
out=${1:-work/gas-auction}
rm -rf "$out/merged"; mkdir -p "$out/merged"
for u in 1 2; do
  (cd $p/harness && CARGO_TARGET_DIR="$PWD/../../../../$out/units-$u" RUSTFLAGS="-C save-temps" \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=$u cargo +1.95.0 build --release --offline --locked 2>&1 | tail -1)
  for f in "$out/units-$u"/release/deps/*.gas_auction_change-*.rcgu.o.rcgu.o; do cp "$f" "$out/merged/u$u-$(basename "$f")"; done
done
ls "$out/merged" | sed "s/-[0-9a-f]\{16\}//g"
