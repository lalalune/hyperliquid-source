# RE-007 · #3913 · Perpetual quote builder ownership

Which calls own a cloned builder vector when the quote unwinds? Can the indexed
Rust tracker recover the missing size check and separate cleanup entries?

**Partial result for fees.** The compiled quote recovers the check and both
cleanup entries. It agrees on 19 synthetic cleanups and one pre-clone
propagation. The complete quote remains 2,757 versus 2,773 bytes. No new
function, window, coverage credit or gate is requested.

Linux x86-64 node #115 alone, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original base `ad57256cb8bdb283786f717dc0d89eaaab1ae9a2`. MIT. All changes
are local to this packet. Build and replay products go to `work/i3913-step2-b`.

## Evidence

Change types: non-ui

Proof of change: [Raw comparisons and traces](records.json) cover the complete
FDE and each complete Rust symbol, all quote code relocation fields, frame and
exception records, the pad comparison, size boundaries and mutations.
[The Rust method](settle.rs) adapts the MIT [indexed quote](../RE-004-fees-perp-quote/quote.rs).
[The prior residual study](../RE-004-i3913-quote-residual-paths/) decoded the pads
without taking them. This replay follows both entries from live interpreted
quote frames and compares them to the compiled Rust, including the exception
pointer across a clobbering deallocation.

Test results: Two serial builds of each of three configurations produced
identical object sets per configuration. Eleven native Rust tests passed.
Eight code mutations, eight relocation changes, one merged landing entry and
a one-share Rust mutant were detected. Repository-wide checks belong to the
coordinator.

Runtime logs: [Offline run](validation.log), [normal inputs and results](normal.tsv),
[registry snapshot](overlap.log). The last failed Rust test in the log is the
expected rejection of the one-share mutant on fixture 13. Only independent
test programs run natively. All captured instructions are read as data.

### Scope check

The [inventory](../RE-004-node115-fees-function-inventory/inventory.tsv#L233)
identifies the quote. The seed catalogue has no reference seeds.
[Pair A](../RE-007-node115-i3913-pair-a/) treated a row writer and
[pair B](../RE-007-node115-i3913-pair-b/) bound three discount frames.
[Volume trees](../RE-004-i3913-quote-volume-trees/) concerns discount helpers and
[trial ledger](../RE-004-i3913-perp-fill-trial-ledger/) follows successful results.
The existing builder and residual tests supply constraints and fixtures.

At `7567116b5c963cc54b1dd307da9224746e5f5a35` the root and its 1,072
explicit shards gave one overlap across all components with the exclusive
range below. Its row in `fp-fees.json` was identical to the original base.
The fees catalogue had 407 aligned first-party windows, 77 raw and 407
relocation-qualified, plus five unequal extents in the registry. The snapshot
is informational. Replay binds the old census and its source extract directly,
so later registrations do not change the reference. No hosted search or PR.

## Reproduce

From the repository root on Linux x86-64 with installed Rust 1.95.0, Python
3.14.10, Capstone 5.0.7 and pyelftools 0.33.

```sh
set -eu
p=research/work-items/RE-007-node115-i3913-step2-b
w=work/i3913-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh"
cmp "$w/normal.tsv" "$p/normal.tsv"
```

Moving the checkout changed the lookup symbol hash and whole object hashes.
Replay keeps both raw reports, checks the archived object digests against
the logged pair and checks the new digests against both fresh builds.
The verifier then compares all other fields, disregarding only the lookup
label hash. Symbol indices, destinations, literal bytes and code bytes
remain exact. Cross-directory whole object identity is unproven.

[build.sh](build.sh) builds only IndexMap 2.10.0 and the allocator ABI
adapter with their locked, vendored dependencies from
[set-referrer](../RE-004-node115-set-referrer/Cargo.toml) and
[bridge-jobs](../RE-002-node115-rayon-bridge-jobs/Cargo.toml).
Cargo uses release, offline, locked, one job and LTO disabled for these
libraries so the test executable can link them directly. The allocator
[adapter](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs)
models jemalloc's call ABI with libc storage. The quote uses rustc 1.95.0,
LLVM 22.1.2, edition 2024, -O, overflow checks, three codegen units, remapped
paths and ET_REL output. The script repeats the earlier module assembly from
`src/node115-fees/src`, reusing volume_fold, referral_volume and stake_delta.
Input hashes include the assembled source and prior probe inputs.

## Observations

ELF VAs below are unrebased. The FDE at `0x124341c` covers
`[0x3c15ba0,0x3c16675)`, file offset `0x3c14ba0`. Direct calls from
`0x44859a0` and `0x4487fa0` occur at `0x4485d69` and `0x4488080`.
The LSDA at `0x2f7ad0` gives the following call-site relationships. Names
describe observed roles. Rust offsets are relative to the new symbol.

| Role | Target call | Target landing PC | Rust call | Rust landing offset |
| --- | --- | --- | --- | --- |
| Builder discount | 0x3c160c5 | 0x3c16642 | +0x522 | +0xa92 |
| Second user lookup | 0x3c162df | 0x3c16642 | +0x5fc | +0xa92 |
| Referral fraction | 0x3c16362 | 0x3c16642 | +0x679 | +0xa92 |
| Residual overflow report | 0x3c165a3 | 0x3c16640 | +0xa33 | +0xa90 |
| Debit carry report | 0x3c165df | none | +0x734 | none |

The two reports use slot `0x64e4ea8`. Only the residual report can see
the clone. The earlier entry there jumps to the shared cleanup. The target
doubles capacity at RSP+0x58 to skip both zero and the absent high-bit
niche. Otherwise it sends the cloned pointer from RSP+0x70, capacity times
32 and flags zero to `0x64df4a0` (RELATIVE to `0x635de30`). RBX saves the
exception for `0x63f0a50`, the PLT entry for `_Unwind_Resume`.

[verify.py](verify.py) uses the existing offline instruction interpreter and
the previous residual fixture builder. Each fault case starts at the quote
entry. At the selected call it looks up return PC minus one in that body's
own LSDA, supplies an exception in RAX and selector zero in RDX, poisons
other volatile integer registers and transfers to the indicated pad with
the existing stack. It records release arguments and stops at Resume.
The no-pad debit case models propagation directly. This is conditional on
unwind delivery. It does not show that any callee throws in production.

With a builder the input capacity is 16 even at lengths 0, 1 and 3.
Length 16 exercises the full fixture buffer. Twelve nonempty cases release
only the allocated copy, once, with sizes 32, 96 or 512. Four empty and
three absent cases skip release. All 19 preserve the exception. The debit
report precedes allocation. The union of earlier ordinary corpora and the
normal twins reaches 579/593 target instructions. Synthetic delivery adds
all 13 pad instructions for 592/593 conditional coverage. The remaining
`0x3c15f86` is the earlier finite-product exclusion.

## Controlled comparison

| Complete build | Bytes | Size checks agreeing out of 8 | Distinct cleanup entries | Third release argument |
| --- | ---: | ---: | ---: | --- |
| Registered source rebuilt | 2757 | 3 | 1 | alignment 8 |
| Same source with allocator adapter | 2735 | 8 | 1 | flags 0 |
| New ownership order with adapter | 2757 | 8 | 2 | flags 0 |
| Target | 2773 | 8 | 2 | flags 0 |

At `0x3c15fbd..0x3c15ff5` the target tests high bits of length and compares
the shifted byte count to `2^63 - 8`. The adapter restores both tests.
A null allocation through the largest accepted count `2^58 - 1` yields
`handle_error(8, size)`. The five larger counts reach
`handle_error(0, size mod 2^64)` without allocation, including `2^59`
and `2^59 + 1` whose wrapped sizes are 0 and 32. Oversized lengths exist
only as interpreted metadata. Native Rust receives valid vectors throughout.

The revised method charges before acquiring the vector, keeps the owned
optional builder live across rewards and moves it into the result before
evaluating the split. This reproduces the separate cleanup entry. Other
source forms are possible. [behavior.rs](behavior.rs) checks 49 successful
results, detached storage, capacity, unchanged inputs after mutation and
drop, and three high-bit panics. Four allocator cases stay in the interpreter.
The normal corpus contains 41 historical cases and 15 distinct ordinary twins
of the injections. TSV columns follow the [original format](../RE-004-i3913-quote-residual-paths/verify.py).
The old 1,536 ordinary quotes also replay on both ledger representations.

The full object model places the quote at its entry VA for interpretation.
Each emitted disp32 is resolved by symbol role using S + A − P with A = −4.
PC32 literals and diagnostics have separate test addresses. The verifier
checks constants from the object, diagnostic source roles, and panic text.
PLT32 and GOTPCREL calls use validated counterpart destinations or explicit
synthetic slots for the Rust allocator and shim. The lookup is hooked.
Discount and ring bodies come from the same interpreted target in both
arms. Allocation, copying, release, reporting, panic and Resume have test
boundaries. The full raw records retain addresses before comparing effects.

Only the LSDA-delimited suffix gets a local aligned comparison. Starting at
Rust +0xa90 and target `0x3c16640`, **43/53 bytes agree raw, 51/53 placed**.
This placement uses the suffix start as origin. The fields are GOTPCREL at
+41 for sized release and PLT32 at +49 for Resume. No masks. The two
capacity loads at offsets 9 and 27 use RSP+0x40 instead of RSP+0x58.
The two different slot displacements remain mismatches. Inverting the skip,
halving the stride, selecting the wrong pointer or losing the saved exception
changes the trace in both arms. Corrupting either relocation's offset, kind,
addend or destination and redirecting the split LSDA entry are rejected.

The new stack reservation is 0x118 versus 0x148. The exception table has
five rows in 36 bytes versus six in 40. The Rust no-allocation shim is
still present. Allocation backend identity, lookup and discount closure,
diagnostic data, panic vtable, CFI, link layout and actual unwinder behavior
remain open. Next isolate how the by-value user copies affect the two
capacity displacements and the placement of the second discount call.
