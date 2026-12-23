# RE-010 #3924 · Central spot_deploy label handler at 0x2c55890

The [dispatch scope](../RE-010-node115-action-dispatch-scope/scope.tsv)
lists an unassigned private callee of the central spot_deploy handler.
Can the MIT [DEX registry pair](../RE-007-node115-dex-registry-deployer-label/)
also reproduce this shorter copy? Reference 17b489b508, prior probe
60259fd860. Static comparison only. The owner is inferred as dex-registry
from the matching message pair, map, duplicate check and state offsets.
Only the central copy is new. No change to acceptance gates.

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

The 2,759-byte caller at 0x2948700 moves three words from rsp+0x90
to rsp+0xc0, passes that address in rcx with r14 in rsi and r15 in
rdx, and calls at 0x294908a. The call bytes e8 01 c8 30 00 select
[0x2c55890, 0x2c55a1b). Its FDE at 0x118cd6c gives 395 bytes.

- A nonzero byte at state +0x42ac returns tag 0x108 before the name check.
- Slot 0x64e7d18 resolves to 0x446a8e0. The call takes a byte pointer
  and length, state +0x7c0 and state +0x90. True returns 0xee with
  the 24 bytes at 0x60e67d (`duplicate deployer label`).
- The hash call at 0x2c55926 takes two words from +0x2e8 and the user.
  The 20-byte user is copied to the stack. A lookup at 0x2c55966
  uses +0x2c8, the hash and a closure containing the copied user
  reference and entries metadata. A hit returns 0xee with 26 bytes
  at 0x60e663 (`deployer label already set`).
- A miss passes the entry (table, vector, hash and key) and moved label
  to 0x26f7950 and returns 0x1a2. The rejection and cleanup paths
  both check nonzero capacity before calling through 0x64df4a0.
  The LSDA at 0x26f790 covers offsets [79,219) with cleanup at +365,
  then [219,395) with no landing pad.

## Implementation and comparison

[verify.py](verify.py) copies the existing locked probe into two fresh
work directories. It selects the prior late engine configuration,
binds the engine reference immediately after the flag test, and
moves the vacant entry insertion into [store.rs](store.rs). The
original arm match and enum are retained. With the reference passed
inline the size is still 395 but instruction order differs. Leaving
insertion inline gives 439 bytes. These are code generation controls,
not evidence of the original source spelling.

The unlinked central FUNC in [bodies.bin](bodies.bin) matches 359/395
raw and 359/359 outside the following four-byte ELF RELA fields.
Each addend is -4. [census.json](census.json) records both bodies,
all offsets, actual symbols, unwind values, control bodies and source
hashes. Each native displacement is decoded and checked separately.

| Offsets | Relocation | Destination |
| --- | --- | --- |
| 84 | GOTPCREL | duplicate check slot 0x64e7d18 |
| 100, 232 | PC32 | compiler strings at 0x60e67d and 0x60e663 |
| 151, 215 | PLT32 | hash 0x2b6e540 and find 0x26fe810 |
| 264, 383 | GOTPCREL | deallocator slot 0x64df4a0 to 0x635de30 |
| 354 | PLT32 | insertion 0x26f7950 |
| 391 | PLT32 | _Unwind_Resume stub 0x63f0a50 |

The compiler CIE, personality, CFA, call sites and LSDA match using
`tools/unwind_compare_115.py` (personality and LSDA pointers compared
by resolution). Each of 395 single-byte mutations fails per build.
The original support crate models the duplicate helper signature only.
The 73-byte store wrapper in the trial and the 993-byte target callee
are different. No helper-body credit, absolute unwind placement, original
type names, vtable recovery, linked image or execution claim. Next
compare the insertion callee with a separately emitted VacantEntry method.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, rustc 1.95.0 (59807616e),
edition 2021, opt-level 3, overflow checks, ThinLTO, 16 codegen units.
Uses the prior indexmap 2.7.1, hashbrown 0.15.2 and tikv-jemallocator
0.6.0 lock. Cargo runs offline with two jobs. See compile_probe for
the exact invocation. Run from root.

```sh
p=research/work-items/RE-010-i3924-spot-deploy-label
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/store.rs"
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
make verify catalogue-check
```
