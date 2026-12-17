# RE-012 #3921 · Perpetual metadata collateral token

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `bfea22c21ce8bed0901fc32c44b49961e02ed5a5`, refreshed to
`c0a694fa571ba51f1f0b1db7e680f786efdd9fb4` with unchanged handler and variant tests.
Does a successful response with no margin tables end after the universe?

## Static evidence

[Selected instructions and data](static.log) use linked ELF VAs. The rodata
offsets equal VAs. The FDEs bound disassembly only. Using the request order
in `src/info-api/src/request.rs` and the [shared handler and HTTP conversion](../../RE-012-node115-vault-summaries-response/README.md),
the name relocations at 0x643a9e0 + 16 × index and signed relative tables give
these normal paths. Request parsing and the HTTP bridge were not rederived.

| Request | 0x600060 slot and arm | Poll result in 0x29738e0 | 0x642598 slot and conversion |
| --- | --- | --- | --- |
| meta | 3 → 0x297611a | 0x2973f3e, ready 0x1a2 → tag 5 at 0x2974c26 | 3 → 0x2f01075 → 0x2efda40 → 0x2f18910 |
| allPerpMetas | 36 → 0x29759f9 | 0x29740e6, non-pending vector → tag 6 at 0x2974db1 | 4 → 0x2f00f46 → 0x2efa8e0 → 0x2eb99a0 |

The array writer calls 0x2f18910 for the first and following elements at
0x2eb99e1 and 0x2eb9a26 with stride 64. The object writer emits universe,
skips marginTables for a zero qword at +0x30, then passes +0x38 and the
15 bytes at 0x6445ed to 0x2ebb830. That helper emits a comma, quoted key
and colon, loads a **qword** at 0x2ebb8d9 and calls 0x2ee1ee0. The unsigned
10,000 comparison, 20-byte digit buffer, 00–99 table and memcpy establish
unquoted decimal output including zero. This resolves the width left opaque by
the [wave 1 probe](../../RE-011-i3921-info-api-json-serializers-wave1-115/README.md)
whose Opaque4 stand-in uses u32. See also the [integer writer](../../RE-002-node115-json-vec-integers-link/).

Reproduce from the root with Bash, Python 3.12.3 and the versions in static.log.
After `make index fde-index`, inspect the full ranges below. The log retains
selected lines with original bytes.

```bash
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c - || exit 1
uname -sm
cargo +stable -V
rustc +stable -V
objdump --version | head -1
readelf -rW "$n" | grep -E '^000000000(643aa10|643ac20|6443288|6442ec8|64e8930|64df508) '
python3 - <<'PY'
from struct import unpack_from
d = open("artifacts/node/115/hl-node", "rb").read()
for a, n in [(0x459ef4,4),(0x5f6361,12),(0x459be0,8),(0x6445e1,12),(0x6445ed,15),(0x642459,200)]:
    print(hex(a), d[a:a+n])
for b,i in [(0x600060,3),(0x600060,36),(0x642598,3),(0x642598,4)]:
    p = b + 4*i
    print(hex(p), d[p:p+4].hex(), hex(b+unpack_from("<i",d,p)[0]))
PY
while read -r a b rest; do
    echo "$a $b"
    objdump -Mintel -d --start-address="$a" --stop-address="$b" "$n"
done < <(grep -E '^0x(29738e0|2f00c30|2efda40|2efa8e0|2eb99a0|2f18910|2ec9bd0|2ebb830|2ee1ee0)\s' work/index/node-115-fde.tsv)
```

## Offline implementation checks

`src/info-api/src/handler.rs` now writes the snapshot's unsigned value after
universe. Zero initializes the synthetic snapshot. No chain default is inferred.
In `src/info-api/tests/handler_and_variants.rs`, apply only the changed BTC
assertion to the base for [before.log](before.log) (exit 101, missing field).
Repeat on the patch, then run the suite for [after.log](after.log) (81 passed).
Logs retain the test output and suite summaries without build paths.

```bash
export CARGO_TARGET_DIR="$PWD/work/re012-perp-target"
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml --test handler_and_variants state_backed_info_responses_match_expected_wire_shapes -- --exact
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml
```

The [narrowing control](narrow.log) fails at the unsigned maximum with
4294967295 instead of 18446744073709551615 (exit 101). The two requests
also cover 9999 and 10000 with an empty universe. Run in an ignored copy
with all locked path dependencies available.

```bash
d=$(mktemp -d work/perp-control.XXXXXX)
mkdir "$d/info-api"
cp -r src/info-api/{Cargo.toml,Cargo.lock,src,tests} "$d/info-api/"
for dep in global-constants node115-{chain-name-codec,spot-mark-codec,json-error-position,json-string-scanner,replica-response-json,risk-candidate-scan}; do
    ln -s "$PWD/src/$dep" "$d/$dep"
done
sed -i 's/self.snapshot.perp_collateral_token$/self.snapshot.perp_collateral_token as u32/' "$d/info-api/src/handler.rs"
cargo +stable test --locked --offline --manifest-path "$d/info-api/Cargo.toml" --test handler_and_variants perp_metadata_renders_the_snapshot_token_as_an_unsigned_number -- --exact
```

These are synthetic rendering tests. No sockets, target execution, compiled
identity comparison, masks or gate claims. The existing single snapshot also
feeds embedded metadata. Multi-venue selection, valid token ranges, live state
projection, universe entry fidelity and errors remain open. Next trace the
nonempty marginTables writer at 0x2ec6470.
