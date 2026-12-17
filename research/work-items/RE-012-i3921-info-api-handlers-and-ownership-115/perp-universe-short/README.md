# RE-012 #3921 • Short perpetual universe replies

Component info-api, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial source 9d3d8090c07c4a2f917f0c0b1bd55335d88df662, refreshed to
6d960a5c7bc348aabd01a7a7d7ddd5826cf268c9 with unchanged src/info-api.
Which fields survive when the four trailing optional values are suppressed?

## Evidence

The [earlier serializer probe](../../RE-011-i3921-info-api-json-serializers-wave2-115/README.md)
identified PerpAssetInfo. The [request trace](../perp-collateral-token/README.md)
connects meta and allPerpMetas to 0x2f18910. The handler still emitted three
fields in a different order. [Static excerpts](static.log) follow the universe
call at 0x2f1895e through both element calls in 0x2ec9bd0 (stride 64).
Addresses are linked ELF VAs. The .rodata section starts at file offset
and VA 0x430400. FDE ranges only bound inspection.

| Write in 0x2f186b0 | Entry offset | Observed value path |
| --- | --- | --- |
| szDecimals | +0x3d | 0x2ec77da zero-extends one byte |
| name | +0x10 | 0x2ec2646 loads pointer and length, quoted string |
| maxLeverage | +0x3c | 0x2ec07b9 zero-extends one byte |
| marginTableId | +0x28 | 0x2ec224a jumps to 0x2ede440, dword load, unsigned branch at 10000, decimal digit pairs and memcpy |
| onlyIsolated | +0x38 | zero skips at 0x2f187be |
| isDelisted | +0x39 | zero skips at 0x2f187f1 |

Both flag writers use 0x2ebc090, which writes literal true for a set low
bit. The short path to the closing brace takes +0x3a = 0, +0x3b = 1,
dword +0x2c = 0 and first qword = 0. The handler models valid booleans and
unsigned wire widths. No inference about admissible trading values or
Rust memory layout follows from these synthetic inputs.

## Reproduce

From repository root after make index fde-index, run in Bash. Selected
instructions retain bytes and omit unrelated nearest-symbol annotations.

```bash
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c - || exit 1
sha256sum "$b"
uname -sm
cargo +stable -V
rustc +stable -V
objdump --version | head -1
readelf -SW "$b" | grep -E ' \.rodata '
readelf -rW "$b" | grep '^00000000064df508 '
for pair in 459be0:8 64457f:10 45a108:4 644589:11 644594:13 6445a1:12 6445ad:10 644407:1 640929:200 641fee:200; do
  xxd -s "0x${pair%:*}" -l "${pair#*:}" -c 32 "$b"
done
for x in 2f18910 2ec9bd0 2f186b0 2ec7750 2ec25a0 2ec0710 2ec2190 2ede440 2ebc090; do
  read a z rest < <(grep "^0x$x\s" work/index/node-115-fde.tsv)
  echo "$a $z"
  objdump -Mintel -d --start-address="$a" --stop-address="$z" "$b" |
    sed 's/ <.*//' | grep -E '^ (2f1894c|2f1895e|2ec9c(ac|be|f6|fb)|2f18[678]..|2ec77(67|da|f5)|2ec78(03|1a|37)|2ec25b4|2ec26(46|4a|62|70|86)|2ec07(27|ae|b9|bf|d9)|2ec21a4|2ec22(2b|36|4a)|2ede4(4b|50|56|5b|6b|b7)|2ede5(05|6b|97)|2ebc0a4|2ebc1(17|3c|40|5a)):' | grep -Ev '^ 2f188(b7|b[e-f]|[c-f].):'
done
```

## Offline checks

For [before.log](before.log), change only the BTC expected body in
src/info-api/tests/handler_and_variants.rs on the initial source. The first
command below after export fails with exit 101. The base cannot supply a
table ID. With the new fields in src/info-api/src/handler.rs and fixture ID
7, repeat and run the locked suite. [after.log](after.log) retains focused
output and suite summaries, 86 passed. Both routes cover two rows, all flag
combinations and unsigned maxima for leverage and ID. Build paths omitted.
Stable rustfmt --check reports unrelated existing differences in both
files. The build warns about an unused import in global-constants.

```bash
export CARGO_TARGET_DIR=$PWD/work/re012-universe-target
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml --test handler_and_variants state_backed_info_responses_match_expected_wire_shapes -- --exact
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml
```

[Corruption control](control.log) couples the flags in an ignored copy.
Exit 101 shows the unexpected isDelisted key on the isolated-only row.

```bash
c=$(mktemp -d work/universe.XXXXXX)
mkdir "$c/info-api"
cp -r src/info-api/{Cargo.toml,Cargo.lock,src,tests} "$c/info-api/"
for dep in global-constants node115-{chain-name-codec,spot-mark-codec,json-error-position,json-string-scanner,replica-response-json,risk-candidate-scan}; do ln -s "$PWD/src/$dep" "$c/$dep"; done
sed -i 's/if a.is_delisted {/if a.only_isolated {/' "$c/info-api/src/handler.rs"
CARGO_TARGET_DIR="$c/target" cargo +stable test --locked --offline --manifest-path "$c/info-api/Cargo.toml" --test handler_and_variants perp_universe_preserves_unsigned_widths_and_independent_flags -- --exact
```

The shared renderer also feeds embedded metadata. Live projection, multiple
venues, nonempty margin tables, later optional values and errors remain open.
Next trace 0x2f19810 for nonzero +0x3a. No target execution, network,
compiled comparison, masks, helper closure or gate change.
