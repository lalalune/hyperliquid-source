# RE-007 #3916 · How are the question book sets encoded in MessagePack?

Risk research allocation, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository base 84def82733. Static ELF analysis and offline Rust builds only.
This packet covers the rmp-serde dependency instances called by the first-party
parents in RE-007-node115-risk-question-rmp. No first-party credit or gate change.

## Registration scope

Only the buffered pair at 0x4151ca0 and 0x4138f30 is new on b0289aa420.
It adds two physical FDEs, one normalized shape, 1084/1178 raw equal
and 1082/1082 equal outside 24 relocation fields. The direct pair already
appears in RE-002-i3929-rmp-seq-layouts. It serves here as a control for
the writer layout and field-to-symbol assignment, with no duplicate credit.

## Evidence

Addresses are ELF VAs with exclusive ends. Each range is one complete .eh_frame
FDE, checked against a distinct compiled function. The table gives the direct
call sites, verified from their rel32 operands in offline.log.

| Range | Caller sites | Inferred field | Writer |
|---|---|---|---|
| 0x417c7e0..0x417ca2d | 0x3c0c143 | Question.o | direct |
| 0x4175b60..0x4175dad | 0x3c0c180, 0x3c03892 | Question.so and four-field o | direct |
| 0x4151ca0..0x4151eed | 0x3c0c4da | Question.o | buffered |
| 0x4138f30..0x413917d | 0x3c0c517, 0x3c03a71 | Question.so and four-field o | buffered |

All four construct an iterator from the three words at the set pointer.
Length fits u32 when its high half is zero. That branch calls write_array_len
and uses a high-bit sentinel for direct output. The other branch allocates 128
bytes, copies serializer state and uses a checked u32 counter. The panic
Location at 0x6481ff8 resolves to rmp-serde/src/encode.rs line 525 column 17
(the counter increment). Each successful iterator step reads one u64. Direct
writers select 0x3d517e0 for the outer write and 0x3d51450 for the temporary
buffer. Buffered writers select 0x3d51450 twice. The latter load depth/config
at +0x18/+0x1a/+0x1c instead of +8/+0xa/+0xc. Element errors free a live
temporary buffer. The cleanup path ends at _Unwind_Resume.

## Implementation and comparison

src/node115-risk-set-rmp adapts the MIT book layouts and callers from
src/node115-risk-question-rmp. Two ordered u64 newtypes explain the same
field split seen in pretty JSON. The real types and their names remain unknown.
The direct writer in the harness uses to_vec (a borrowed FallibleWriter),
the nested writer uses an owned Vec. Caller order binds the distinct symbols.
Rebuilt parent sizes are 507/449 and 886/824 versus 507/449 and 843/781.
No new parent comparison is claimed.

Two clean ThinLTO builds reproduce the same bodies and RELA records. Each
function has 542/589 raw-equal bytes and 541/541 equal outside 12 four-byte
fields. Total 2168/2356 raw, 2164/2164 unmasked, zero fully raw-equal
functions. Two normalized shapes, two physical copies per shape. All 48
fields are recorded with symbol, offset, kind, addend -4 and target address
in records.json. Only PC32, PLT32 and GOTPCREL fields are masked. check.py
checks all destinations and four dynamic GOT bindings, compares relative
readelf CFI rows, rejects a low-bit flip at every byte and a one-byte window
shift, and finds precisely three differences with the other writer kind.
bodies.bin contains compiled bytes only. offline.log includes target hex.

The extra EmptyMap callers exercise serialize_map(None) for both writers.
Without them a trial built four 606-byte functions with configuration loads
before malloc and an extra spill. This follows the second-user approach of
RE-001-i3925-vaults-btreeset-collect-seq. LLVM import limit 70 leaves next
out of line. Neither choice establishes the original project's build flags.
The tests exercise empty sets, duplicates, unsigned endpoints, 15/16-element
array headers and field order in this model. No captured code ran.

## Remaining gaps

The rebuilt array headers at 0x3d50270/0x3d50540 and sequence ends at
0x41acea0/0x41acd70 match outside their own relocation fields. Those helper
bindings are unchecked. The iterator 0x37c4aa0 is 471 bytes versus 439 built.
The integer writers 0x3d517e0/0x3d51450 are 626/901 versus 1966/926 built.
No helper registration here. Next isolate the direct writer's inlining
differences. LSDA, allocator and panic implementations, vtables, linked
layout, complete data and whole-component identity remain open.

## Reproduce

From the repository root, with fresh target directories and the vendored
paths pinned in Cargo.toml and Cargo.lock. The checker uses the ELF reader
from RE-007-node115-risk-question-entry and the CFI comparison approach
from RE-007-risk-question-sets. To regenerate the two compiled evidence files,
add --write to the first check only.

```sh
p=research/work-items/RE-007-risk-set-rmp
s=src/node115-risk-set-rmp
for i in a b; do
  cargo +1.95.0 rustc --manifest-path "$s/Cargo.toml" --target-dir work/rmp-$i --release --offline --locked -j5 --bin risk_set_rmp -- -C save-temps -Cllvm-args=-import-instr-limit=70
  python3 "$p/check.py" work/rmp-$i
done
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --target-dir work/rmp-a --release --offline --locked -j5
python3 "$p/register.py"
make catalogue
make verify catalogue-check
```
