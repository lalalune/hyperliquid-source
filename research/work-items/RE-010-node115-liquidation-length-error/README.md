# RE-010 #3924 · Which address accompanies liquidation error 0x158?

Component action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ed2bfce786. Static analysis of two complete FDEs. All addresses
are ELF virtual addresses and all instruction offsets are hexadecimal.

## Evidence

| Group router | Direct call | Callee, end exclusive | First RAX definition |
| --- | --- | --- | --- |
| 0x4d90ba0 | 0x4d90c35 | 0x523f7f0..0x523ff15 | RDX + 0x7c0 |
| 0x4d90d40 | 0x4d90dd5 | 0x523ff20..0x5240645 | RDX + 0x1330 |

The [earlier group probe](../RE-010-node115-dispatch-low-group-router/main.rs)
models the inner failure as TooMany with the current asset set address.
In both copies +0x3a7 reads the length through R8 + 16. The unsigned
comparison at +0x3ab branches at 10001 to +0x6b8, which writes tag
0x158 and stores **RAX** at result + 8 (49 89 46 08 at +0x6be).
This differs from the outer guard at +0xda, which writes RSI at +0xe9.

[verify.py](verify.py) decodes all 434 instructions per function and
walks the direct predecessor edges back from the inner store. It visits
141 instructions before stopping at the two definitions of RAX, with no
intervening call. On entry +0x180 computes the context address in the
table. After a successful guard +0x3d5 saves R8 to stack + 0x28.
At loop end +0x5f0 reloads that slot into RAX. This is the only explicit
RSP-relative write overlapping the slot. The verifier checks both edges,
the 9999, 10000 and 10001 thresholds and changes the reload to a store
in a scratch copy to ensure the reaching definitions change.

Assuming the called helpers respect the caller's stack locals, the word
on rejection comes from the DEX address calculation for the first set or
from the previous set on subsequent iterations. The current set pointer
is still in R8. The evidence is consistent with unused enum storage.
It does not establish an error payload type, an externally observable
pointer, or what any caller does with that word.

## Implementation and comparison

[liquidate.rs](liquidate.rs) tests a unit variant and a checked reference
in a local Result. In a temporary copy, the verifier substitutes this
function into the existing MIT group probe, removes its allocator shim,
switches the classifier error to a unit variant and adjusts context padding.
It builds a standalone classifier rlib (256 CGUs) and the groups probe
(16 CGUs, ThinLTO, object output) twice per layout. The arrays RUST and
subprocess arguments in verify.py specify the full rustc commands.

[attempts.json](attempts.json) retains both original and unplaced compiler
bodies, SHA-256 values and all object fields. Of two 1829-byte windows,
zero are raw equal, zero relocation-qualified and two unmatched. Each
has 429 raw equal bytes. Ignoring only the 19 four-byte compiler fields
(PC32, PLT32, GOTPCREL) still leaves 1330 of 1753 bytes different in
each body. That diagnostic cannot qualify a match because the instruction
layouts differ. At +0xa rustc reserves 0xc8 bytes versus 0xd8 in the
node. The rebuilt inner error stores RBP at +0x69b. The repeated builds
agree. No byte registration or gate change.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc
1.95.0. From the repository root, no binaries under analysis are run.

```sh
p=research/work-items/RE-010-node115-liquidation-length-error
python3 -B "$p/verify.py" --write
python3 -B "$p/verify.py" >work/liquidation-length.log
cmp work/liquidation-length.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

## Limits

The direct graph does not model exceptional edges, arbitrary aliased
writes or dynamic reachability. The masked fields have no destination
credit. Helper bodies, layout, vtables, unwinding and behavior remain
open. Next compare a borrowed validation helper across a crate boundary
to test whether the successful reference survives in the loop header.
