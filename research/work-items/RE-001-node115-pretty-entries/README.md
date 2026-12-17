# RE-001 #3929 · Three pretty JSON entry writers

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1b5e74fa7d. All three starts have empty attribution in
RE-001-node115-fde-residual-ledger-s3. Research allocation foundation,
dependency vendored-crates. The compiled functions are serde_core
1.0.229 SerializeMap::serialize_entry with serde_json 1.0.154
Compound and PrettyFormatter. No first-party credit or gate change.

## Observations

The ranges are complete .text FDEs in ELF virtual addresses, end exclusive.
census.json records each caller, key LEA through direct call in hex, raw
comparison, compiler fields and their observed destinations. frames.txt
records the call bytes and both CFA programs.

| FDE | Caller and call site | Key | Raw agreement | Outside relocations |
|---|---|---|---|---|
| 0x4656720..0x4656b97 | 0x4484470 at 0x4484577 | n at 0x7d0933 | 1040/1143 | 1039/1039 |
| 0x4656e30..0x46572ec | 0x4490a70 at 0x4490b76 | side_names at 0x7d1d9a | 1120/1212 | 1116/1116 |
| 0x465d680..0x465d845 | 0x38d01e0 at 0x38d02f6 | U at 0x7a03fd | 428/453 | 425/425 |

Each begins by calling 0x4713ba0 for the key. The exceptional state
references the literal at 0x7db8e6 and vendored serde_json/src/ser.rs
664:42 via 0x6493ad0. The first writer passes words at +0 and +8
to itoa 0x4301950. The second passes pointer/length pairs at +8/+16
and +32/+40 to 0x46708b0. The last writes null for tag 2^63+1,
uses a tree iterator at 2^63 and otherwise scales ring indices by 224
before calling 0x4619400. These are inferences about layouts and field
roles. The names of the original value types remain open.

## Implementation and controls

The MIT Rust probe uses the tagged enum caller population from
RE-005-node115-pretty-newtype-entry and the iterator from
RE-001-node115-pretty-collections. The extra callers keep key
serialization separate. A minimal direct-entry build inlined it
and produced 1236 bytes for the string pair and 787 for the optional
map. No compiler or dependency edits in the measured builds.
An array and a tuple of two NonZeroU64s give identical code and
operands. Only the array is registered. A tuple of derived u64
newtypes has the same length but differs at 47 unmasked positions.
The string pair is modeled by [String; 2]. The optional map uses
an eight-byte key and a 216-byte stand-in payload. The Rust test
covers extrema, escaping, absent, empty and singleton cases.

Two fresh builds produced identical bodies.bin and bodies.json.
Of 2808 bytes, 2588 agree raw. All 2580 outside 57 four-byte ELF
RELA operands agree. Zero raw-equal bodies, three relocation-qualified.
Only kinds 2, 4 and 9 with addend -4 are masked. For every operand the
checker decodes the node destination and tests a displacement mutation
that would survive masking. Entry and unwind-range mutations fail.
All three frame programs agree and have no LSDA.

Key, reserve, itoa and escaping helpers agree outside their own fields.
The local 1835-byte collector differs at 14 bytes near its key writer.
census.py separately rechecks the compiled RE-002-i3929-pair-store-json-seq
object for 0x4619400. No helper gets new credit. Dynamic memcpy and
panic slots, panic string and Locations are checked. Transitive helper
operands, private payload semantics, whole-program placement and
exception tables beyond these frames remain open. Next check whether
the key writer calling convention also explains the vector at 0x4641d80.

## Reproduce

From the repository root on Linux x86-64 with the locked crates cached.
Rust 1.95.0, LLVM 22.1.2, release ThinLTO, overflow checks, 16 codegen
units, save-temps and v0 symbols. Only probe tests execute. The target
is read statically. MANIFEST.sha256 pins inputs and outputs.

```sh
p=research/work-items/RE-001-node115-pretty-entries
d=$(mktemp -d work/entries.XXXXXX)
export CARGO_BUILD_JOBS=2
CARGO_TARGET_DIR="$PWD/$d/test" cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
for run in a b; do
  python3 "$p/census.py" --build "$d/$run"
  python3 "$p/frames.py" "$d/$run" | diff -u "$p/frames.txt" -
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
```

For initial generation use census.py --build with --write and
register.py --register before make catalogue. Only this packet's
entries move to dep-vendored-crates-06.
