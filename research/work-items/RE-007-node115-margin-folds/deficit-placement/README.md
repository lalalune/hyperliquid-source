# RE-007 #3916 — Deficit vector producer placement

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `440ee96ffbb1aede7507657cac83669ffecafd4c`. Static observation.
Does the parent Rust implementation reproduce all 52 relocation bytes of
the existing 880-byte window at ELF VA [0x3beb390,0x3beb700)?

## Reproduce

From the repository root with Python 3, Capstone 5.0.7, GNU readelf 2.42,
rustc 1.95.0 (59807616e, LLVM 22.1.2) and fresh build directories.
The parent harness and lockfile use the source hashes in ../records.json.
Only the independent Rust tests execute. No captured code runs.

```bash
p=research/work-items/RE-007-node115-margin-folds
for out in /tmp/risk23{a,b}; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build --locked --offline --release -j3 \
    --target-dir "$out" --manifest-path "$p/harness/Cargo.toml"
done
cargo +1.95.0 test --release --offline --locked -j2 \
  --manifest-path "$p/harness/Cargo.toml" --target-dir /tmp/risk23tests
python3 -B "$p/deficit-placement/check.py" /tmp/risk23{a,b} >/tmp/def23
cmp /tmp/def23 "$p/deficit-placement/result.json"
```

## Evidence and interpretation

Both builds agree on the source symbol, FDE extent, bytes and RELA tuples.
The shared totals-placement reader checks target FDE bounds, the three calls
at 0x3914520, 0x442dbc0 and 0x4473dc4, 213 instructions and 25 branch edges.
result.json includes raw compiler and target hex, FDE ranges, operand sources
and the placed body. Only compiler RELA fields change, by S + A - P with S
the GOT slot for indirect calls. No masks. Agreement rises from 828/880 to
880/880. All 880 single-byte flips and 13 eight-byte binding shifts fail.

The mapping to deficits.rs is inferred. The first negative value comes
from cross totals (0x3beb3ea), then isolated rows use available (0x3beb64c).
Both growth sites (0x3beb48f and 0x3beb673) resolve via 0x64e95d0 to
0x43bc3d0, witnessed outside this body at 0x446c928. The signed subtraction
event references impl_ntl.rs line 70. The conversion failure uses the same
message, vtable and qtys/mod.rs line 847 as available. Cleanup calls the
deallocator through 0x64df4a0 and resumes through 0x63f0a50.

Witness selection uses known destinations. This tests consistency of placement
with disjoint instructions. Helper bodies, original linker choices, full
vtable identity, source diagnostic paths and unwind metadata remain outside
this comparison. No new registry entry, denominator or gate. Next compare
the producer's exception table and determine which calls reach each cleanup.
