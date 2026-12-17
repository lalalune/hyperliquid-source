# RE-001 #3906: latency-report lazy-lock initializer and indirect callback ownership

Foundation; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference commit `b3b10d3320b947977cca9ec9976dc908d6097ad4`.
Independently authored MIT Rust, static ELF inspection only. No target execution.

## Question and incremental result

The latency-status packet calls critical reporting at `0x150b310` but leaves its
body as a stand-in. The held-identity packet resolves two TLS lookups inside that
caller, not its lazy identity initialization. This packet reconstructs its
77-byte initializer and the two 212-byte callbacks reached through its Once table.
It does not re-claim the caller, TLS lookup, lock-ID constructor, or neighboring
observer setup at `0x15d2fb0..0x15d31c7`.

Read overlap context:
[latency status](../RE-001-node115-foundation-latency-status/README.md),
[held identity](../RE-001-node115-held-identity/README.md),
[observer consumers](../RE-001-node115-lu-vtable-consumers/README.md), and
[observer reconstruction](../RE-012-node115-tcp-reports/observer-box/README.md).
Current upstream `src/node115-base/src/lazy_mutex.rs` already expresses name
cloning, OnceLock initialization and enabling deadlock detection. The new result
is target-bound full-body comparison and callback-table ownership, not discovery
of those high-level operations. The seed catalogue has no inferred-address seeds.
Foundation catalogue scope includes `base/lazy_mutex.rs`; seed/path attribution
alone does not establish these boundaries. Prior worker branch
`codex/re115-1-1` covers grace-clock and predicate work, not these bodies.

## Observations

All coordinates are ELF virtual addresses, ends exclusive. Actual `.eh_frame`
FDE extents and input digest are verified on every replay; original offsets and
body hashes are in `result.json`, selected original instructions in
`target-disassembly.txt`.

| Body | FDE | Result |
| --- | --- | --- |
| Initializer | `0x15d31c7..0x15d3214` | 77 source / 77 target bytes; 65 raw equal, 77 equal after three checked ELF relocations |
| Mutable callback | `0x15d2ed0..0x15d2fa4` | 212 target / 220 source; complete ten-block CFG comparison |
| Other table callback | `0x15d8450..0x15d8524` | 212 target / same 220 source; complete ten-block CFG comparison |
| Reporting caller (context only) | `0x150b310..0x150baaf` | FDE and body digest pinned; no reconstruction claim |

At `0x150b793` the caller loads identity-cell address `0x64efed0` into RDI;
`0x150b79a` calls the initializer. It reads the state at cell+40, returns when
zero, and otherwise passes state, true, stack capture, table `0x6401170` and
Once Location to slot `0x64df9f0` (RELATIVE destination `0x5c87d50`). The capture
contains the borrowed name, length, cell pointer and a stack-byte pointer.

The table's first three words are `(0,8,8)`. Its +24 and +32 RELATIVE entries
resolve to `0x15d8450` and `0x15d2ed0`. At `0x5c87e44` the Once helper contains
`call [rax+0x20]`. The slot association is direct ELF evidence; identifying the
Rust trait methods as consuming/mutable is inferred, not a recovered symbol.
Replay pins that dispatch instruction, not the whole Once implementation.

Both callbacks load the capture through a pointer-to-pointer, clear its name
pointer before work, and reject an already-null pointer. They reject lengths
above `isize::MAX`; zero length uses dangling pointer 1 without allocating.
Nonempty names are allocated, null checked and copied through imported `memcpy`.
The `(capacity,pointer,length)` triple reaches constructor slot `0x64e1078`
(destination `0x154c700`) with `base/src/lazy_mutex.rs:35:29`. The callback writes
byte 1 at output+32, then publishes the 40-byte result to the cell. Constructor
failure precedes publication. The Rust `Identity`, `Cell`, `Name` and field names
are descriptive layout hypotheses, not recovered types.

The two Once Locations are `library/std/src/sync/once.rs:219:20` and `219:49`.
All three source locations, table words, seven RELATIVE bindings, and the dynamic
`memcpy` symbol are read from the target and checked. Helper destinations are
recorded in `result.json`; binding a destination is not proving its implementation.

## Reproduce

From repository root, no arguments (also independent of current directory):

```sh
python3 research/work-items/RE-001-i3906-foundation-ownership-lock-init/replay.py
```

Requires Linux x86-64, rustc 1.95.0, Python 3, pyelftools, Capstone 5.0.7 and GNU
objdump. Tools/versions are in `result.json`. Uses existing `tools/bole_rate115.py`
ELF reader and FDE parser. No Cargo dependencies, downloads, target invocation or
parallel builds; each rustc invocation is sequential. Temporary objects, the
compiler disassembly, compiled tests and reports go to a unique ignored `work/`
directory. Checked-in observations are not overwritten by replay.

`helper.rs` is independently authored from the observed ABI and operations.
Two builds per candidate use `--edition=2021 --crate-type=lib --emit=obj`,
`panic=unwind`, `codegen-units=1`, optimization `z` for initialize and `3` for
consume. Both object hashes must agree. All expected source relocations must
be accounted for, type PC32 for data and GOTPCREL for indirect calls, addend -4.
Initializer equality places only its three actual compiler relocations in memory
for comparison; no synthetic executable or transplanted body is produced.

Callbacks retain unequal full extents. `cfg.json` records every block, instruction,
edge and fallthrough. Normalization replaces RIP displacements with independently
checked binding names and branches with destination block labels; `js`/`jns`
length tests normalize to explicit negative/positive edges. Nonbranch encodings
remain exact after zeroing only RIP displacement bytes. Nothing is truncated to
force byte equality. Nonreturning error helpers are an explicit assumption.

## Checks and original failure

`tests.rs` executes only the independent Rust with recording helper stubs. It
covers state zero and four nonzero states, empty and binary names, null captures,
lengths 0/1/isize::MAX/isize::MAX+1/usize::MAX, allocation failure, constructor
unwind without publication, retry and repeat consumption. These are model tests,
not target runtime differential tests; real concurrent Once behavior is excluded.

The initial comparator ignored encoding differences when decoded operands were
equal: XOR-one at callback offset 114 escaped. The original failed assertion is
preserved in `initial-control-failure.txt`. The comparator was tightened to compare
nonbranch encodings too. Final replay rejects 501 XOR-one target mutations (one
per byte across 77+212+212), and a compiled source mutation clearing the enabled
flag. The initializer mutation control is exact bound-byte comparison; callback
mutations use the same full CFG comparator as the positive comparisons. This is
not an exhaustive all-bit/all-value mutation claim. `offline.log` preserves the
successful test and comparison output.

`make doctor verify` passed (analysis ready; exact rebuild not ready).
`make reproduce` passed for both retained artifact inventories.
`git diff --check` passed. Full suite and catalogue remain coordinator checks.

## Limits and next question

No gate change or full identity claim. Callback extent mismatch, real Once
synchronization and poisoning, allocator behavior, constructor semantics, dynamic
memcpy implementation, unwind/LSDA closure, original source types, and the full
reporting caller remain outside this comparison. The callback's unused stack-byte
capture is retained for layout, without assigning it a source-level purpose.
Next resolve the constructor's complete helper/data closure and the surrounding
reporter's remaining lazy-cell branches.

Initial fetch retries encountered an existing `.git/shallow.lock`; no lock or
unknown files were removed. The remote reference subsequently advanced to
`2df19b9c77d87f27e65a5a380aafc291cee2279c`. That tip was checked for the three
subject addresses, recent #3906 commits, and upstream lazy-mutex Rust. The only
README hits are the adjacent observer packets cited above. No source, shared
registry, prior evidence or gate was modified.
