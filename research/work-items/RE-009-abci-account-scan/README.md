# RE-009 #3923 · Which account rows trigger check result 129?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 554c7cfaf0. Static comparison with one new state predicate.
No gate change.

## Observations

ELF VAs, half-open FDEs. [census.json](census.json) includes decoded
call bytes, target and reference unwind records, object fields, destinations,
hashes and controls. The [nested action checks](../RE-009-abci-nested-job/README.md)
use the same predicate at the following instructions.

| Worker call | Check | Predicate call | Store 0x81 |
|---|---|---|---|
| 0x5b3c490 | 0x5921e20 | 0x59221f7 | 0x5922200 |
| 0x5b361e0 | 0x5921480 | 0x5921857 | 0x5921860 |

Both callers test AL and skip the tag store when it is zero. The predicate
at 0x55ffa50 reads its first word at RDI+0x398. Negation overflow selects
the ordered tree. The other path sets up two ring spans with stride 168.
At +0x100 and +0x1a4 the comparisons use 16 and 4 bytes at offsets
120 and 136 of a pair, or 112 and 128 of its value. The two equality
masks are combined and reduced against 0xffff. A match returns true.
Exhaustion returns false. The tree path obtains the value pointer in RDX
from the call at +0x193. Only this call leaves the function.

## Inference and scope

[Signer guards](../RE-010-i11358-signer-guards/README.md) associates
this state offset with SpotMeta.ta2 and the key with a quote token.
The matching model scans **values** for the resolved 20-byte account.
The key itself is invisible to the comparison. Allocate this predicate
to the ABCI action precheck because it takes the enclosing state and
both workers use it to decide refusal. The underlying spot metadata,
its population and persistence remain separate. This does not establish
exclusive ownership, token semantics, the original crate split or the
behavior of the remaining checks.

## Compiled comparison

[up.rs](up.rs) implements a generic two-form borrowed iterator.
[scan.rs](scan.rs) models the offsets, loops over it and exposes the
tree iterator method independently. The prefix and unused fields are
opaque. Direct rustc builds need only the pinned sysroot. The verifier
compiles two independent copies, including the called helper, and
requires their reports and [unplaced predicate](bodies.bin) to agree.

| Whole FDE and STT_FUNC | Raw equal | Outside relocations | Fields |
|---|---:|---:|---:|
| 0x55ffa50..0x55ffc85 | 561/565 | 561/561 | 1 |
| 0x513f720..0x513f948 | 536/552 | 536/536 | 4 |

Only the predicate is registered. The rust-alloc helper already has
an entry. Its two unwrap Locations resolve to btree/navigate.rs
534:47 and 161:36. Both GOT calls use 0x64df830 resolving to 0x1680c10.
Check the object PLT32 call to the actual BTreeMap iterator symbol,
its PC32 and GOTPCREL fields, and place all five four-byte fields
using observed destinations and addend −4. CIE and CFI agree. The
predicate has no LSDA. The iterator LSDA agrees after personality
binding to 0x5cad7b0. No vtable is used here.

A full same-size FDE scan finds one other predicate hit at 0x2c6f7c0.
Its destination 0x2390650 is distinct. Redirecting this call passes
the mask and fails placement. Exclude the peer and all tree helper
hits from new credit. Flipping one bit at every position survives
masking exactly in the field bytes and never survives placement.
Removing the inline hint from Map::iter preserves the 565-byte size
but leaves only 386/561 equal outside the field. The separate synthetic
tests check empty, wrapped and multi-level inputs and misses in both
parts of the address. They run only the independent Rust model.

## Reproduce

Linux x86-64, Python 3.12 with repository requirements, rustc 1.95.0,
LLVM 22.1.2, edition 2024, opt-level 3, checked overflow, upstream
rlib with embedded bitcode, downstream staticlib with PIE, ThinLTO,
one CGU and inline threshold 150. These flags describe the probe.
From repository root compare with [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-account-scan
rustfmt +1.95.0 --edition 2024 --check "$d"/*.rs
bash "$d/test.sh"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/scan29.log
cmp "$d/offline.log" work/scan29.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --write. Register once on a base without the
window using `bash "$d/register.sh"`, stage the packet and run
`make catalogue`. Full path reachability, panic internals and final
link layout remain open. Next isolate the preceding agent membership
branch in the two checks.
