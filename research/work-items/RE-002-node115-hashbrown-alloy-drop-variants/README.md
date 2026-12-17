# RE-002. Alloy and REVM drop functions

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) compares complete unmodified Rust function
sections from [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)'s
thinlto_w2b harness. Its lock includes alloy-consensus 1.7.3,
alloy-primitives 1.5.2, revm-bytecode 11.0.1 and revm-interpreter
37.0.3. These identify the probe inputs. Original versions and concrete
types remain unverified.

The [earlier candidate](../RE-002-i3929-harness-same-extent-census/)
at each start had the same extent and ELF relocation records. The
alternate probe removes 133 discrepancies outside these fields.
All 3,653 non-relocation bytes across 19 FDEs agree. The raw count
rises from 3,523 to 3,656 of 4,245 bytes. All 148 four-byte fields
remain unresolved, including three bytes that happen to agree.
Zero FDEs are byte-for-byte equal.

| Compiler drop layout | FDEs | Bytes per FDE |
| --- | ---: | ---: |
| Signed TxEip1559 | 3 | 241 |
| Signed TxEip2930 | 3 | 241 |
| ArcInner of BytecodeInner | 2 | 180 |
| ArcInner of BytecodeInner | 1 | 175 |
| FrameInput | 1 | 113 |
| Vec of Log | 9 | 239 |

The last nine previously used ReceiptWithBloom. The Vec of Log
layout supplies an independent comparison, without attributing
the original caller to that type. One additional FDE at 0x2310540
is an excluded control. [Archive value ownership](../RE-009-node115-archive-value-ownership/)
record 14 uses ReceiptWire and produces the same 239 bytes with
the same fields, illustrating the ambiguity. Its earlier owner and
measurement remain unchanged.

The [records](records.json) preserve the original index and symbol,
both comparisons, changed offsets, input hashes, relocation symbols,
offsets, widths, kinds and addends. Each STT_FUNC occupies its complete
executable section and matches an exact .text FDE span. [All source
bytes](bodies.bin) come from compiler objects with untouched zero
placeholders. The replay flips the low bit of each byte in turn,
including the control, and drops each individual relocation in turn.
Any edit outside a field or any missing field defeats qualification.
No node or compiler probe execution is required.

## Offline proof

The [log](offline.log) records two separate sets of compiler outputs.
Use Rust 1.95.0 on Linux x86-64 with Python 3.14 and pyelftools 0.33. Repeat the commands in a fresh directory per run.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-alloy-drop-variants
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/alloy-drop-variants.XXXXXXXX")
h=thinlto_w2b
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$d/rebuild.py" "$build"
```
