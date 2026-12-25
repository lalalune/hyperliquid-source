# RE-010 · lalalune/hyperliquid-source #3919 · Question settlement collector

The two upper question handlers call the **same 696-byte collector**. The
existing exchange Rust expression reproduces its complete instruction body
with an LLVM inlining adjustment. Count one proposed `rust-alloc` dependency
window, zero new first-party bytes. The caller functions remain open.

Linux x86-64 node #115 only, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout and reference source at
`3cd8446c63d55ccd4a9908f5bf4388fc25984a79`. MIT packet. All addresses
are linked ELF VAs with exclusive ends. File offset for this code is VA
minus 0x1000. The verifier uses section headers.

## Why this function

The [triplet study](../RE-008-i3919-question-settlement-triplet-115/)
interpreted the parents and the [upper comparison](../RE-010-i3919-exchange-upper-outcome-pair/)
compared their instructions to one another. The [earlier Rust fold](../RE-010-node115-key-string-chain-fold/)
matches 0x2b7f3a0 only, below the other collector at 0x2345e90.
The [exchange inventory](../RE-010-i3919-exchange-owned-inventory/candidates.tsv)
lists the selected callee as dependency-generic. The i3919-a/b trading
slices and i3919-pair-a/b Pc writers and JSON switches are separate.
The catalogue seed list is empty. No online issue or PR query was made.

The original registry had 131,870 node rows across the root and 1,177
shards. A live recheck at `3483a634ba9cdf32ecf21f2831f5073bf8270604`
had 131,892 rows and 1,184 shards. Neither had an overlap. The replay
checks Git blobs from the original commit with lazy fetching disabled,
so a later registration leaves the baseline reproducible.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) covers two serial offline builds,
static ELF and object checks, negative controls, and comparison of the
independent Rust model with the interpreted caller and collector.
Repository-wide checks belong to the coordinator. From the repository root
with the local Git base, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33,
Linux taskset and installed Rust 1.95.0, run

```sh
set -eu
p=research/work-items/RE-010-node115-i3919-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/collector.rs"
bash "$p/replay.sh"
python3 -B "$p/inventory.py" --live
```

The final command reports the current registry separately. Replay writes
only below `work/i3919-step2-a/`. Only locally built Rust fixture programs
run natively. No captured code runs, and no external service is used.

Proof of change: [collector.rs](collector.rs) isolates the five-line
iterator expression at [question_settlement.rs](../../../src/exchange/src/question_settlement.rs#L323).
The pinned source comparison guards this expression. [replay.sh](replay.sh)
uses rustc 1.95.0 (59807616e, LLVM 22.1.2), Linux x86-64, opt-level 3,
overflow checks enabled, ThinLTO and 16 codegen units. It compiles the
Rust-side vendored libc 0.2.191, tikv-jemalloc-sys 0.6.1 and
tikv-jemallocator 0.6.0 from the earlier fold harness's locked versions.
No Cargo resolution, C allocator build or final link is needed for the
object comparison. Native behavioral tests use the system allocator.

| Build of the same expression | STT_FUNC | Unplaced equality | Outside RELAs | Placed without masks |
| --- | ---: | ---: | ---: | ---: |
| Default inlining, separate Chain::fold call | 496 | unequal extent | unscored | unscored |
| LLVM inline threshold 300 | 696 | 662/696 | 656/656 | 696/696 |

Both sets of compiler objects repeat byte for byte. The threshold is an
experimental way to obtain the observed inlining, with no claim about
historical compiler arguments. The selected object has no call to fold.
One FDE matches all fixed bytes. Before placement there is one
relocation-qualified-only function and zero raw matches. After binding
there is one exact match and zero residual differences over that same range.

Runtime logs: [records.json](records.json) includes the original and
selected objects' function bytes and RELAs, the wrapper-to-collector
symbol edges, peer instructions, target bytes, unwind records, execution
vectors and controls. [candidate.json](candidate.json) proposes the
[unplaced object](raw.hex) and actual RELA list. [placed.hex](placed.hex)
is separately computed from that object. No second candidate, registration,
gate change, shared source edit or patch is requested.

## Observed instructions and placement

At 0x55d513e in 0x55d46f0 and 0x55d5f8e in 0x55d5540 the E8 destination
is [0x5b82340,0x5b825f8). Each caller builds a 72-byte iterator at
rsp+0x100 and passes rsp+0x178 for the result. Later calls at 0x55d51f7
and 0x55d6047 go to the distinct, already compared settlement helpers
0x55d4420 and 0x55d4150. The target FDE at 0x13c14e4, CIE 0x103d604 and
LSDA 0x3f8a9c agree with the compiler on extent, frame program, CIE
content, personality name and four decoded call-site rows. The unwind
reader resolves the personality and LSDA pointers symbolically. This
does not claim equality of the raw linked frame addresses.

[verify.py](verify.py) requires full symbol names and instruction operands.
Every field is four bytes with addend −4. Placement writes signed little-endian
destination + addend − field VA. Only these 40 bytes are excluded from
the fixed-byte comparison.

| Field offsets | Type | Destination and basis |
| --- | --- | --- |
| 0x63, 0x8c | GOTPCREL | Error and malloc slots 0x64df498, 0x64df480 also used at 0x5b82f84, 0x5b82f9a |
| 0x193, 0x1d4 | GOTPCREL | sdallocx slot 0x64df4a0 also used at 0x5b822b6 |
| 0x26c | PLT32 | Reserve 0x5963a10 also called at 0x5b83128 |
| 0x28f, 0x2ac | PLT32 | Chain drop 0x5b1f550, unique fixed-byte match |
| 0x299 | PLT32 | Vector drop 0x5b0fd50, observed choice among nine matching bodies |
| 0x2a1, 0x2b4 | PLT32 | _Unwind_Resume PLT 0x63f0a50, JUMP_SLOT 0x64ee178 |

The three main slots carry RELATIVE addends 0x141e264, 0x6355830 and
0x635de30 respectively. Both drops, reserve and its finish_grow at
0x5963650 reproduce in full with their bindings. They already have rows
and receive no additional credit. An observed vector-drop choice and
peer-supported reserve assignment are required. This is conditional
placement, without a unique prediction of the linker layout. No direct
vtable reference appears here. Allocator implementations, dynamic loader
effects, full unwinding and whole-ELF identity remain outside this check.

## Behavior and controls

[behavior.py](behavior.py) uses tools/x86_115.py starting at caller +0x9ce
with synthetic saved arguments, stopping at the collector call to check
all nine iterator words. It then interprets that entire callee on the normal
path with allocator hooks. It verifies allocation size, release of the
input buffer by capacity, moved string pointers, output guards, order and
binary64 values. The inferred rows are 32-byte loser pairs becoming
40-byte triples with +0.0, followed by the single +1.0 winner. Five
fixtures across both callers produce 50 compared rows. The independent
Rust −0.0 mutant changes exactly 20 loser bit patterns across the five
fixtures. The five winners remain unchanged.

For synthetic total count floor((2^63−1)/40) the forced null allocation
reaches the error hook with alignment 8. One more element skips allocation
and reports alignment 0. These are arithmetic probes only. Changing JBE
to JB flips the boundary outcome, and changing the stored zero at 0x5b824a2
changes the loser bits. The byte checks reject 5,568 single-bit object
changes (including nonzero placeholders), ten each of omitted fields,
changed addends and redirected operands, two truncations and 42 alternate
reserve/drop placements.

The harness assumes prior question validation and one winner. It excludes
callback effects and the parent validation and cleanup paths. The next
comparison is the 701-byte lower collector at 0x2345e90 with its outlined
fold and different allocation-failure cleanup. The 974-byte 0x2c5bac0
insertion mismatch and all three 3,658-byte parent identities remain open.
