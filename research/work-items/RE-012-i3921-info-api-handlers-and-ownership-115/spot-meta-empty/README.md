# RE-012 #3921 · Empty spotMeta response order

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e934c4c3f5f7d7558628b6d3f22388cac305b668 refreshed to
f2a310460fef21055166a81b71970e1a075bb2e4 with unchanged info-api and reference packet.

## Evidence

The [request trace](../../RE-015-node115-spot-meta-response/README.md)
connects spotMeta through tag 7 to the call at linked ELF VA 0x2ef5ce1.
Its verifier passed 128 instruction checks and 26 corruption controls.
[Selected disassembly](static.log) extends that trace through both zero counts.
The FDEs constrain inspection only. At 0x2f1911b the initial separator
state is 1 in the high byte. The first field skips the comma and sets
that byte to 2. The second emits the comma at 0x2ec4b85.

| Key VA and value | Vector offset | Count load | Zero branch | Closing bracket store |
| --- | --- | --- | --- | --- |
| 0x459be0 universe | 0 | 0x2ec8f4b | 0x2ec8f90 → 0x2ec901c | 0x2ec9029 |
| 0x644663 tokens | 0x18 | 0x2ec4bdb | 0x2ec4c20 → 0x2ec4cb2 | 0x2ec4cbf |

Both paths write the key, colon and opening bracket before testing the
qword at vector +0x10. Zero bypasses the row call and retains both brackets.
This yields `{"universe":[],"tokens":[]}` on success. The default
InfoStateSnapshot reversed those keys. The parsed JSON values are identical,
but the response bytes differ. The separate SpotMetadata writer already
uses this order. Only the default in src/info-api/src/handler.rs changes.

## Replay from repository root

Use Bash after make index fde-index. Tool versions and patched hashes are in static.log.

```bash
set -eo pipefail
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
uname -sm
cargo +stable -V
rustc +stable -V
python3 -V
objdump --version | sed -n '1p'
sha256sum src/info-api/{Cargo.lock,src/handler.rs,tests/handler_and_variants.rs}
python3 -B research/work-items/RE-015-node115-spot-meta-response/verify.py
python3 -B - <<'PY'
import sys, struct
sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va
data = open("artifacts/node/115/hl-node","rb").read()
for lea in [0x2f19127, 0x2f19150]:
    key = lea+7+struct.unpack("<i",read_va(data,lea+3,4))[0]
    size = struct.unpack("<I",read_va(data,lea+13,4))[0]
    print(hex(lea), hex(key), size, read_va(data,key,size))
PY
while read -r a b rest; do
    echo "$a $b"
    objdump -Mintel -d --start-address="$a" --stop-address="$b" "$n" |
    grep -E '^ (2ef5ce1|2f191(10|1b|27|33|38|3b|4c|50|5c|61|64|93)|2ec8(ed4|edb|edf|ef5|f00|f18|f26|f3c|f4b|f63|f82|f8d|f90|f9c)|2ec90(1c|29|34)|2ec4(b64|b6b|b6f|b85|b90|ba8|bb6|bcc|bdb|bf3|c12|c1d|c20|c2c|cb2|cbf|cca)):'
done < <(grep -E '^0x(2ef5c90|2f190f0|2ec8ec0|2ec4b50)\s' work/index/node-115-fde.tsv)
```

Apply only src/info-api/tests/handler_and_variants.rs to the base for
[before.log](before.log) (exit 101). Repeat with the handler fix for
[after.log](after.log) (exit 0), then run the suite (82 passed).
Logs retain the focused test output and suite result lines.

```bash
export CARGO_TARGET_DIR="$PWD/work/spot3921/target"
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml --test handler_and_variants spot_meta_preserves_wire_order_for_empty_and_supplied_snapshots -- --exact
cargo +stable test --locked --offline --manifest-path src/info-api/Cargo.toml
```

The supplied synthetic body guards against hardcoding an empty reply in
dispatch. It tests pass-through only. No sockets, captured execution,
compiled identity comparison, masks or gate claims. Live state construction
and debug metadata remain unresolved. Next trace the source of the optional
debug field at 0x2f18de1.
