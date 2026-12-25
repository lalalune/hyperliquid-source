# RE-008 #3926 · How does the RPC batch builder handle a partial lookup?

Consensus allocation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base a2810ac4bb. Static object comparison, MIT probe. All addresses
are ELF virtual addresses and ends are exclusive.

## Evidence

The [batch builder](../RE-001-node115-rpc-batch-stop-rules/README.md)
at 0x4faef80 calls 0x50f95f0 at 0x4faf12b. The comparison at 0x4faf130
branches to 0x4faf2be on a signed-minimum capacity. The
[previous failure-path analysis](../RE-008-node115-part-consensus-03-proof/README.md)
and [flat-ring model](../RE-008-node115-rpc-flat-materializer/README.md)
describe the observable result. The new comparison connects both sides
of the flag handoff to a single ordinary Rust collect expression.

The outer adapter clears a byte at rsp+7 and passes its address after
the iterator and environment to 0x5b9cab0. The inner function advances
by 32 bytes per key. On a miss it sets the flag and returns the prefix.
On success the outer function moves the three vector words. On failure
it writes the sentinel, releases the handles in order and frees storage
if capacity is nonzero. Empty input succeeds. A first miss returns failure
without decrementing any handle.

The locked decrement at 0x50f9680 uses the same slow path slot as both
collector cleanup calls. If the call at 0x50f9689 unwinds, the landing
pad at 0x50f96cb skips the current element and processes the suffix.
A second unwind from 0x50f9715 enters 0x50f971a. See [offline.log](offline.log)
for the raw call-site tables, frame programs, slots and the S + A - P
placement results.

## Implementation and comparison

[batch.rs](batch.rs) models a slice iterator and a borrowed
pair of Arc stores. Each key produces an optional Arc handle. The
iterator is collected into an optional vector. [model.rs](model.rs) places the Arc and row vector specializations upstream.
It adapts the MIT [header and parent layouts](../RE-008-node115-rpc-constructor/up.rs). The value type, store layouts, field
meanings and lifetimes are witnesses. The traced lookup remains an
external Rust call. The reserve and keep functions supply compiler context.
The build uses the repository's MIT [allocator](../RE-008-node115-rpc-constructor/alloc.rs)
and the source-position technique of [batch 8](../RE-008-node115-consensus-identity-batch-8/README.md)
to set the observed caller to node/src/consensus/rpc.rs line 139 column 51.

| Complete FDE and compiled symbol | Raw | Outside RELA | Placed |
|---|---:|---:|---:|
| RPC batch 0x4faef80..0x4faf555 | 1331/1493 | 1325/1325 | 1493/1493 |
| core try_process 0x50f95f0..0x50f9720 | 281/304 | 280/280 | 304/304 |
| Vec SpecFromIter 0x5b9cab0..0x5b9cce7 | 516/567 | 507/507 | 567/567 |

Two new relocation-qualified windows, zero raw-equal and zero unmatched.
The builder contributes 1,493 first-party bytes. The outer adapter
contributes 304 rust-core dependency bytes. The previously registered
batch 8 collector is a callee check only. All three come from the same
compilation. Both direct edges bind the actual compiled symbols. The
inner path and Location have separate string copies
in the objects, including a trailing zero for the Location path. The
target shares the same 25-byte prefix at 0x432e8e. Whole string pool
placement is open.

[census.py](census.py) adapts the MIT [store cleanup comparison](../RE-008-node115-rpc-store-cleanup/census.py).
It retains unmodified [bodies](bodies.bin) and [records](census.json).
Only 63 four-byte ELF PC32, PLT32 and GOTPCREL fields are excluded
from the non-relocation score. Four accesses to the LazyLock state at
+24 have addend +20. All other addends are -4. Each destination is checked
separately. The ELF CIE agrees outside its personality reference, the
frame range and CFI agree ignoring padding, and the LSDA bytes agree.
The checker rejects truncation, extension and a low-bit mutation at
each of 2,364 positions, including all operand bytes.

Two wrong implementations retain the full outer bytes. A 31-byte key
changes inner offsets 40 and 227. Passing true to the trace wrapper
produces a 570-byte collector. The caller match alone cannot recover
the lookup stride or flag.

## Batch builder at 0x4faef80..0x4faf555

The same build also emits the full parent. Both worker stores are
borrowed through a shared reference. The probe follows the header chain
using store two and materializes each list of transaction keys using
store one. The first header is required. The incremented height-like
field can only stop a nonempty prefix. A cost exceeding 20,000,000
stops before insertion. Reaching 300 rows stops after insertion. A
missing next header preserves the prefix only for the all-zero key.
These are the previously observed stop rules. The proposed Qc/Tc
variants and height and parent projections are layout inferences.

Two indirect calls at 0x5a77f19 and 0x5a79853 use RELATIVE slot
0x64ebb90. The builder has 288 instructions, 33 local branches and 42
relocation fields. The call at 0x4faf12b targets the matched adapter.
The builder LSDA has 18 call-site ranges. The verifier compares the
whole table from the object and checks both edges through the same
object build.

A plain saturating addition produces a 1,483-byte builder. The
[RPC frame probe](../RE-012-node115-rpc-frame-read-poll-partial/README.md)
suggested a checked sum with a saturating fallback. The new probe uses
overflowing_add and selects saturating_add on overflow. This gives
the extra copies through rcx and both conditional moves at 0x4faf1d0
and 0x4faf1d4. This is a code generation finding. Source spelling is
unknown. Both versions leave r13 at the unsigned maximum on overflow.

The 299-row control changes byte 674. A 19,999,999 cost limit changes
bytes 603 and 604. Changing the lookup flag leaves this parent
unchanged, just as it leaves the outer adapter unchanged.

The lock and cost boundaries are external. The probe models the shared
guard at 0x64f01d8 by a LazyLock with an opaque initializer. The checker
compares the two header Locations at 129:14 and 155:18 and the guard
Location at 0x63fe278. It compares static and vtable data before dynamic
relocation, checks target RELATIVE bindings for the initializer and
two method slots, and checks the corresponding object pointer fields.
It does not prove equivalence of the functions behind these pointers.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0 and LLVM 22.1.2.
From the repository root with a fresh output directory, [build.sh](build.sh)
builds an O3 model rlib, then emits O3 probe objects with checked
overflow, sixteen codegen units and ThinLTO requested. No linked executable or captured code runs.

```sh
set -eu
p=research/work-items/RE-008-node115-rpc-try-process
(cd "$p" && sha256sum -c MANIFEST.sha256)
out=$(mktemp -d work/rpc-try.XXXXXXXX)
bash "$p/build.sh" "$out/first"
bash "$p/build.sh" "$out/second"
python3 -B "$p/census.py" "$out" >"$out/offline.log"
cmp "$p/offline.log" "$out/offline.log"
objdump -d -Mintel --start-address=0x4faef80 --stop-address=0x4faf555 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50f95f0 --stop-address=0x50f9720 artifacts/node/115/hl-node
```

## Results and limitations

The comparison covers the three selected bodies under the stated
placement. Actual lookup, trace, allocation, growth, drop and panic
implementations, personality linkage, integrated layout, other callers,
and full data and vtable identity remain outside the comparison.
No progress gate change. Next compare the shared initialization path
at 0x1568de0 to determine what the two stopping branches observe.
