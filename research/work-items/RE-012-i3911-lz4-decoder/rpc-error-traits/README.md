# RE-012 #3911 Borrowed and boxed RPC decompression errors

Transport, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and source base 5d31a8551cbf51c6cd6c1dda1c9f73d35b305d60.

## Reproduce

Follow [rpc-error-dispatch](../rpc-error-dispatch/README.md) through
both fresh locked builds. Reuse its compiler flags, Cargo inputs,
pyelftools 0.32 and Rust 1.95.0 artifacts. From repository root run

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-error-traits
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" >work/lzproof/traits2.log
cmp "$q/offline.log" work/lzproof/traits2.log
```

## Evidence

Change types: non-ui

Test results: Both links and two static replays agree. No node or
probe execution. [Raw output](offline.log) includes the dispatch
prerequisite, ELF VAs, symbols, FDE bytes and every slot relocation.

Proof of change: Start with the short-input constructor's object_ref
and object_boxed symbols. Follow each RIP-relative projection to the
Error table, then the Display upcast at +40. The following addresses
are observed. Types are inferred from the independent Rust link.

| Projection | Display | Error | Size / align | Drop |
| --- | --- | --- | --- | --- |
| DecompressError | 0x6496718 | 0x6496738 | 24 / 8 | null |
| ErrorImpl holding it | 0x64968f8 | 0x6496918 | 80 / 8 | 0x47752b0 |

The boxed Display callback at 0x477ab90 calls object_ref at +8 of
the anyhow dispatch table then jumps through +32 of the returned
trait table to 0x4753c10. The two source methods of the borrowed
error (source and deprecated cause) share 0x47752f0 in #115 despite
separate linked entries. Both return None. Borrowed type_id at
0x4775330 reads exactly the downcast constant in each image. The
wrapper uses another constant at 0x4775350's load destination.
Both 16-byte values differ between probe and node. Both description
methods reference the same matching 40-byte message.

## Comparison and limits

Runtime logs: offline.log. Count each distinct target FDE once.
582/687 bytes agree before placement across 14 existing entries.
687/687 agree after assigning all emitted relocation destinations
from target operands. This tests code conditional on observed layout.
No other masks. Both 120-byte table pairs match raw. With listed
callback bindings the 20 RELATIVE records improve from 320 to
480/480 bytes. Rebase each formatter's five compiled branch offsets
relative to its body and regenerate signed offsets at 0x7dfbd4 and
0x7e14b8. All 40 bytes agree. Rotating either dispatch order,
perturbing each relocation addend or flipping a placed code byte fails.

Controller candidates for overlap review are the two 120-byte regions
and their 20 RELATIVE entries. Keep existing code denominators.
No claim of TypeId, transitive helper, linker or component identity.
Next trace the 0x47795c0 cleanup helper shared with boxed drop.
