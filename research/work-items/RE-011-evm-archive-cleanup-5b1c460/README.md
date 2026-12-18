# RE-011 #3918 | Drop of the archive wire block body

Component evm, dependency rust-core. Linux x86-64 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference a530fdfb43. Can the independent wire models explain
normal and exceptional cleanup shared by the three archive writers?

## Evidence

ELF virtual addresses. The complete 0x5b1c460..0x5b1c623 FDE has calls
from the MessagePack serializer at 0x5af7b17 and 0x5af7b37, from the
pretty writer at 0x5af7e41 and 0x5af7fa1, from the compact writer at
0x5af818d and 0x5af8292, and from 0x5b1c3dd in outer cleanup. Each
edge is decoded from the enclosing FDE. Indirect xrefs remain open.

At 0x5b1c486 the first loop advances by 304 and calls 0x5b1ccc0.
At 0x5b1c4bc the second loop addresses element+0x58, loads a vtable
from element+0x40, advances by 768 and calls slot +32. At 0x5b1c510
the word at body+0x30 is tested for the minimum signed value and
zero. Otherwise the allocation size is 48 times that word. Cleanup
at 0x5b1c5e8 passes body+24 to 0x5b26350. This fits the order of
transactions, ommers and optional withdrawals in the BlockBodyWire
model from RE-011-alt-evm-decoders. The serializer harness's earlier
314-byte drop specialization used shorter stand-ins.

## Implementation and comparison

build.sh combines the MIT transaction definitions before TxHash from
RE-011-node115-evm-signed-wire-176a1f0, the Header definition from
RE-011-evm-block-vectors-3da0cd0 and body.rs. The allocator comes
from the locked RE-011-node115-evm-block-node-176cc20 harness.
Rust 1.95.0 (59807616e), LLVM 22.1.2, opt-level 3, overflow checks,
ThinLTO and three codegen units. Retaining the drop pointer emitted
a complete STT_FUNC. At 16 units the probe gave 446 bytes, with
test/jle in place of the final negation and two branches.

One new relocation-qualified Rust core specialization. 415/451 raw,
399/399 outside 13 disjoint four-byte PLT32 and GOTPCREL fields with
addend -4. No raw-identical or unmatched functions in the selection.
The controls 0x5b1ccc0 and 0x5b26350 already have registrations and
receive no new credit. They agree outside their fields, including
the direct linkage from this build. census.json retains the four
signed table offsets at 0x93d720, helper comparisons, raw target
bytes and differences, GOT bindings, CFI and LSDA comparisons.
Transaction tags above three branch around the table. The test
checks each table entry against an instruction boundary.

## Reproduce

From repo root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and fresh output directories run

```sh
F=research/work-items/RE-011-evm-archive-cleanup-5b1c460
W=work/iter71
mkdir -p "$W"
(cd "$F" && sha256sum -c MANIFEST.sha256)
for f in da db; do
    bash "$F/build.sh" "$W/$f"
    python3 -B "$F/census.py" "$W/$f" > "$W/$f.txt"
    cmp "$F/offline.log" "$W/$f.txt"
done
```

Use --write with census.py to regenerate and python3 -B "$F/register.py"
before make catalogue. Swapping the first two vectors keeps the
72-byte outer size but gives a 433-byte drop. The comparator also
rejects short, long, shifted, missing-mask and single-bit changes
at every unmasked byte.

## Limits

No execution of captured artifacts or identity gate request. Unknowns
include the concrete vtables, allocator and panic body identity,
complete CIE and personality linkage, all other instances and final
placement. Next trace the vector writers at 0x5097b40 and 0x5087400
to confirm their strides against these two destruction loops.
