# RE-006 #3915 • Can Rust reproduce the four midpoint order constructors?

- Component `orderbook`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference tree `4cbc23f9cc3e1f6f33a5a4d0234efcb496f4de1d`. See [RE-014](../RE-014-mid-market-order-builder-115/README.md) for the earlier behavioral model. [mid.rs](mid.rs) uses this repository's clock and order layouts from [spot system orders](../RE-006-node115-orderbook-spot-system-order-match/lib_jem.rs) and error envelope from [perp rest](../RE-006-node115-orderbook-perp-rest-match/lib_jem.rs).
- Observed scope covers four whole builder FDEs. Field names, Rust types and economic interpretation are inferences. No gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools, Capstone and rustc 1.95.0 installed, run

```sh
p=research/work-items/RE-006-i3915-mid-builders
mkdir -p work
rustfmt +1.95.0 --edition 2024 --check "$p/mid.rs"
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial generation used `python3 "$p/verify.py" --write --register | tee "$p/offline.log"` then
`(cd "$p" && sha256sum README.md mid.rs verify.py bodies.bin unplaced.bin windows.json offline.log > MANIFEST.sha256)`.
[offline.log](offline.log) records tool versions and per-copy results. Each configuration builds twice in fresh work directories. Commands from each directory are

```sh
rustc +1.95.0 --edition 2024 $flags mid.rs --test -o tests
./tests --test-threads=1
rustc +1.95.0 --edition 2024 $flags mid.rs --crate-type rlib -Ccodegen-units=256 -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=pie -Csave-temps -Cllvm-args=-inline-threshold=250
```

The flags below are additive `--cfg` names. Only the test build links and runs, using a recorder and test doubles. No Cargo dependencies, node or visor execution.

## Evidence

All coordinates are VAs. Each direct E8 is decoded from its caller's FDE. The end excludes alignment. Each qualifying STT_FUNC spans the entire compiler section.

| Builder range | Caller FDE / call site | Flags | Insert | Raw equal |
|---|---|---|---|---:|
| 0x58f4c70–0x58f505e | 0x55988f0 / 0x559a3c0 | none | 0x5901dd0 | 931 |
| 0x58f5060–0x58f544e | 0x5594f60 / 0x5596a5c | second | 0x5909b30 | 930 |
| 0x58f5450–0x58f583e | 0x54dc210 / 0x54dc5de | wide | 0x5901dd0 | 931 |
| 0x58f5840–0x58f5c2e | 0x54db9a0 / 0x54dbd6e | second, wide | 0x5909b30 | 930 |

Asset at book +0x110 selects a 0x510-byte metadata row by division by 10,000.
The pointer and length are at +0x7c8/+0x7d0 or +0x1338/+0x1340.
The error word 0x156 is dropped before reading the pair at book +0xa8.
Either zero input rejects with the two words 0x8000000000000000 and
0x800000000000000a. The floor midpoint avoids overflow. Side 0/1
selects 1.03/0.97 or 1.2/0.8 in the wide case. Rounding precedes
unsigned clamping and tick selection. Side 1 adds a full tick even on
a multiple. Both increment and product saturate. The minimum limit is
one. The 0xe0-byte record includes price at +0x90, nonnegative clock
milliseconds at +0x98, and the pair of constants 6/1 or 1/4 at +0x48/+0xdc.

## Implementation and comparison

[windows.json](windows.json) records the raw deltas, unlinked fields,
placements, literal bytes, xrefs, helper sizes and hashes, and unwind bytes.
[unplaced.bin](unplaced.bin) and [bodies.bin](bodies.bin) concatenate four
1,006-byte Rust symbols in table order before and after placement.
3,722/4,024 bytes agree raw. All 4,024 agree after applying only 21
compiler PC32/PLT32/GOTPCREL fields per symbol with addend −4. The
placement uses the explicit destination table in [verify.py](verify.py).
No comparison masks remain. Each symbol has just one candidate among
all 1,006-byte FDEs when searching with those 84 field bytes excluded.
No credit for 0x23e3b40 or 0x23e3f40.

All nine scalar/vector constant references and the 43-byte panic string
compare directly. Dynamic relative addends verify the round and panic
slots, personality, debug vtable and panic location pointers. The unwind
PLT stub resolves to _Unwind_Resume. The CIE (32 bytes), FDE (84) and
LSDA (36) agree after placing personality, CIE, PC and LSDA references.

Per configuration three host tests check the missing-market panic,
clock clamp, offsets and 1,127 nonpanic RE-014 fixtures (1,121 limits
and six missing prices). The fixture SHA-256 is checked in the replay.
The tests normalize the side low byte for price selection, use a fixed
clock and substitute the valid-row tick formula. They exclude the RE-014
panic rows. Each comparison rejects 1,006 single-byte mutations, 21 wrong
destinations, one truncation, one omitted field, one wrong kind and one
wrong addend. Both builds must agree on bytes, relocations, pools,
unwind and helper summaries.

## Results and limitations

The optional insert argument is absent. The `Option<u32>` projection
recovers the zeroed ECX and the register allocation for the clock clamp.
`Option<u16>` and `Option<u8>` gave the same caller bytes in probes. With
`Option<u64>`, five bytes outside the fields differed across four instructions
in each build. The caller alone cannot determine the width. Both insert
FDEs spill ECX and R8D at +0x52/+0x56 to stack offsets 0x68/0x180.
At +0xe71, +0x215a and +0x2606 both copy those slots as adjacent
32-bit words to +0xac8, +0x3d8 and +0x888 respectively. These are
local operand observations. The payload meaning, signedness and live
paths through all stack reuse remain open. Rust bool
models canonical sides only. The target can copy other side bytes.
The local Location differs from the target's l1/src/dex_registry/clearinghouses.rs
line 11 column 29. Vtable size/alignment agree but the debug implementation
is a projection. Local drop glue is 337 bytes versus 842 at 0x44e0810.
The pair, tick and insert wrappers are six-byte boundaries versus 650
at 0x50eaf10, 507 at 0x5a01110 and 16,153 at either insert. This packet
credits no helper, panic runtime, data or whole-ELF identity. Separate
registry evidence exists for the [pair reader](../RE-006-best-price-22f6370/README.md),
[tick helper](../RE-004-i3908-b-ticks/records.json) and
[drop glue](../RE-010-node115-error-drop-copies/records.json).
Next check
which insert callers provide a present payload and where it is consumed.
