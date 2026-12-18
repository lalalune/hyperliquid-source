# RE-009 #3923 · How does the third batch runner order checked rows?

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. The [batch fold](../RE-009-node115-abci-batch-fold/README.md)
left 0x22ee150 open. This comparison follows the call at 0x27066b9
through collection, before the action collector call at 0x270671e.
All coordinates are linked ELF VAs with exclusive ends.

## Evidence

The partition spans 0x22ee150..0x22eea54. It consumes 144-byte rows,
tests the two-byte tag at +32 against 0x1a3 at the iterator boundary,
and takes an action pointer from +0. The dword at action +16 selects
the first bucket on 0x86. The two predicates take this field's address
and short-circuit in the following order. The header locations and
subsequent iterator moves distinguish check order from output order.

| Test | Vec header from rsp | Iterator from rsp | Output bucket |
|---|---|---|---|
| Tag equals 0x86 | +0x28 | +0xa0 | 1 |
| 0x64e4f58 → 0x36c5b00 | +0x58 | +0xe0 | 3 |
| 0x64e4f60 → 0x36c5680 | +0x40 | +0xc0 | 2 |
| Remaining rows | +0x70 | +0x100 | 4 |

The chain begins at rsp+0x98 with a leading one. The call at
partition +0x71f reaches 0x2b7f060..0x2b7f392. Its four iterator
descriptors start at +8, +40, +72 and +104. Each loop moves
144 bytes per row through memmove at 0x64df568 and advances the
initialized count. Empty ranges skip the copy. The four normal
iterator releases and three cleanup releases all target 0x28260e0.
Calls at partition +0x7be and +0x8f1 reach the chain destructor
0x2314d70. Its seven iterator references include a tail jump.

## Implementation and comparison

The [priority source](../RE-009-abci-batch-priority/priority.rs)
used for the upper runner also produces this larger body with the
chain collector inlined. [up.rs](up.rs) adapts the MIT batch-fold
probe's base and run types. Sharing its push specialization supplies
the four indirect growth calls at 0x64e4f50 → 0x5962fc0.
[verify.py](verify.py) combines the priority source with the MIT
[allocator boundary](../RE-009-node115-abci-history-heights/probe.rs)
and two opaque predicate declarations. The external row crate uses
one codegen unit. The caller uses three and ThinLTO. With default
post-RA sinking the candidate is 2,317 bytes. Disabling that pass
keeps the allocation failure block next to the null check and yields
the target extent. This is a sufficient build context. Neither that
option nor these crate boundaries are established as original.

| Start | Body | Raw equal | Outside RELA | Fields | LSDA sites |
|---|---|---:|---:|---:|---:|
| 0x22ee150 | Partition | 2160/2308 | 2144/2144 | 41 | 26 |
| 0x2b7f060 | Chain::fold | 758/818 | 758/758 | 15 | 11 |
| 0x2314d70 | Chain drop | 155/192 | 148/148 | 11 | 8 |
| 0x2305400 | Vec drop | 241/261 | 237/237 | 6 | 3 |
| 0x231dc90 | finish_grow | 217/233 | 217/217 | 4 | 0 |

Two object builds agree. Each comparison takes a whole STT_FUNC
and an indexed .eh_frame FDE. Of four and sixteen equal-size FDEs
respectively only the stated partition and fold qualify. Register
these two once, with the fold assigned to rust-core. The other three
already have windows. Only actual four-byte PLT32 and GOTPCREL fields
with addend -4 are excluded. Explicit placement reproduces 3,812 bytes
across these five bodies. The verifier checks local symbol identity,
RELATIVE addends, memcpy and memmove GLOB_DAT names and unwind PLT
identity. CIE, CFA and LSDA agree with the personality symbol paired
to 0x5cad7b0. No vtable placement is needed in these five extents.
[census.json](census.json) retains raw differences, symbols, all
bindings, frames and offsets into [bodies.bin](bodies.bin).

The shared build has three further comparisons. The reserve at
0x231e050 differs in 17 of 130 unmasked bytes and qualifies with
the default pass restored. Iterator cleanup at 0x28260e0 gives 195
versus 260 bytes. The status drop at 0x2308120 gives 253 versus 479.
Their caller operands are bound by role and destination. Full status
variants, predicate semantics, allocator internals, transitive helper
identity, linked layout and the ABCI denominator remain open.
No gate changes. Next isolate the status representation in the
per-action fold at 0x2705280.

## Reproduce and controls

From checkout root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 and LLVM 22.1.2. [offline.log](offline.log) gives the
exact rustc commands. No external dependencies or captured execution.
Only the independently compiled [synthetic tests](tests.rs) run.

~~~sh
D=research/work-items/RE-009-node115-abci-live-batch-priority
bash "$D/run.sh" >work/recheckP78.log
cmp "$D/offline.log" work/recheckP78.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_abci_batch_*115.py tests/test_byte_window_overlaps.py tests/test_register_census_delta.py tests/test_byte_windows_io.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

Registration on the base used `bash "$D/register.sh"` then
`make catalogue` with the packet staged. Symbol replay tolerates
only Rust/ThinLTO hash renumbering. The comparison rejects changed
opcodes, extents, missing exception tables and redirected operands.
Both a 0x87 selector and exchanging the two middle buckets keep the
extent and fail text comparison. Synthetic lengths 0, 1, 4, 5, 16,
33 and 129 check stable order including overlapping predicates.
The synthetic classes carry no domain claim.
