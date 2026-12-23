# RE-011 · #3918 · 0x0811 lending position callback and cleanup

Component `evm`, worker B. Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout and reference source base
`724f3d16415d4a506ae8443035b59711a1751aa5`. New Rust and checks are MIT.

**Partial result.** Can one Rust callback perform both ordered searches and
preserve the distinct unwind paths between them? The reserve search at
`0x38e6031` sits inside an explicit 33-byte region with no local landing
pad. The default build omits that region. Changing inference in the store
crate restores it, taking the comparison from 31 to **32 of 32 call sites**
with the same table coverage, landing destination relative to cleanup,
and action. Both Rust builds still exceed the target by ten bytes.

## Prior work and allocation

The [user reply](../RE-004-bole-user-reply-115/README.md) interpreted the
first 1,757 bytes with a parser hook and excluded the 207 cleanup bytes.
[Part 05](../RE-011-node115-part-evm-05-proof/README.md) followed the
position ring but left the tree and reserve selection outside that Rust
path. The [pair values](../RE-004-bole-halves-115/README.md) comparison
owns `0x46df170`. The earlier i3918-a/b and i3918-pair-a/b packets cover
logs, system transfers, user membership and database cloning. The seed
list is empty. The [inventory](../RE-011-i3918-evm-function-inventory-115/inventory.tsv)
places this callback in the read cluster.

[registry.log](registry.log) records the live checkout during the work.
Two scans of the root and its 1,177 then 1,184 shards found 613 distinct aligned first-party EVM
intervals, three extent failures elsewhere, and no overlap with either
`[0x38e5d00,0x38e64ac)` or `[0x38e2e10,0x38e35f0)`. Worker A targeted 0x0813 and 0x0800. The other lead was
left alone. Both ring helpers already have dependency credit. No helper
is submitted again. Only [candidate.json](candidate.json) is proposed,
as an **extent-mismatch** row for the complete caller. In a temporary
verification root, `tools/byte_progress.py` loaded that single row with
the authenticated target and both evidence pins. It reported
`unmatched-extent` with no aligned comparison. Zero new aligned,
raw-equal or relocation-qualified windows. No registry or gate change.
The live registry and moving Git refs are outside replay. Hosted PR counts
were unavailable offline and no submission was made.

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records tool versions, exact commands and successful offline comparison. The coordinator owns the repository-wide checks.

Proof of change: [compiler.json](compiler.json) retains both compilations, post-ThinLTO declarations, complete text, exception tables, search bodies and raw relocation symbols. [records.json](records.json) has target frames, input hashes, placements, call signatures and failing controls. [comparison.txt](comparison.txt) gives full disassembly in ELF virtual addresses, with the Rust start placed hypothetically at the same address.

Runtime logs: [validation.log](validation.log) includes the independent Rust driver. Neither the captured node nor any placed text was run.

### What changes at the reserve call

The address row at `0x646e720` ends in `0811`. Its RELATIVE slot
`0x646e738` selects `0x38e5d00`. The unwind header leads to FDE
`0x121fb90`, CIE `0x103d604`, LSDA `0x2d141c`, text file offset
`0x38e4d00`, length 1,964. The Rust symbol, section and object FDE
all span 1,974 bytes. All 405 target and 407 Rust instructions decode.

| ELF call | Target exception-table range, exclusive end | Action on unwind |
| --- | --- | --- |
| `0x38e6021` · describe tag `0xfa` | `0x38e6015..0x38e6026` | `0x38e640d` drops at `0x38e6415` |
| `0x38e6031` · reserve ring | `0x38e6026..0x38e6047` | explicit zero pad and zero action |
| `0x38e6053` · describe tag `0xf1` | `0x38e6047..0x38e6058` | `0x38e63f8` drops at `0x38e6400` |

The two builders pass the address of the tagged error at `rsp+0x20` in
RSI. The respective cleanup blocks pass that same slot in RDI to
`0x3d57b80`. Both resume at `0x38e641d`. If the drop itself unwinds,
the `0xfa` path selects `0x38e6422`, the `0xf1` path `0x38e6407`.
Both use action 1, filter −1 and slot `0x64df4c0`. A later position
miss converts `0xf1` through `0x64e9570` at `0x38e61ba` with no local pad.
The decoder call uses action 3, filter 1. Its catch path rejoins the
13-byte invalid-input allocation at `0x38e5fc1` on both exits.

[build.py](build.py) changes only the `balances` rustc invocation with
`-Cllvm-args=-disable-nounwind-inference`. The final declaration of
the reserve search loses `nounwind`. This restores the missing
`[+0x328,+0x349)` row containing the Rust call at +0x333. Default
13 rows and 92 section bytes become 14 rows and 96 bytes. The target
also has 14 rows and 96 bytes, with 28 bytes still different. The
candidate and target parsers consume 93 bytes each. A missing row is
distinct from a row with zero pad, recorded as null versus [null,0].
A nonzero pad is compared by offset from the first cleanup immediately
after UD2. This comparison does not assume the original build used
this compiler flag or that a valid ring lookup can panic.

### Implementation and placement

[prepare.py](prepare.py) uses the locked, vendored
[batch 6 harness](../RE-011-node115-evm-identity-batch-6/harness)
for the address and uint64 decoder, gas preflight, panic boundary and
codegen split. It imports the [reserve probe](../RE-011-node115-reserve-read-0812-partial/harness)
store, errors and saturating Vec reply path. Changes are confined to
scratch. The stand-in for Spot exposes just the observed count at +0x38.
[store.rs](store.rs) adds the user tree and default, and [position.rs](position.rs)
implements ordered checks, the position lookup, two independently optional
amounts and ABI reply. Keeping a function pointer to the amount helper
preserves the three-pointer argument. A first exploratory build split
the arguments and gave 1,910 bytes. The retained A/B test uses identical
source and the same helper ABI on both sides.

The two actual Rust ring symbols in this build identify their call targets
by full raw equality against separate FDEs. The 308-byte reserve search
matches `0x4556410`, the 284-byte position search matches `0x455b7b0`.
Other symbols use explicit binding hypotheses in [verify.py](verify.py),
including slot checks against .rela.dyn. The indirect `[rax+0x20]` drop
is checked by its addressing form only. Four-byte fields are 14 PLT32
and 18 GOTPCREL using destination or slot plus addend −4 minus the field
VA, plus two TPOFF32 fields using −0x460 plus 0 and 8. No byte masks.

[body.bin](body.bin) and [placed.bin](placed.bin) retain the complete
unplaced and placed candidates. Both fail the extent check. No aligned
byte score is assigned to the caller. The separate cleanup projection
starts at the first landing pad in each table and ends at each FDE end.
Of these 207 bytes, 64 differ raw and 18 after placement. Fourteen are
PC-relative fields reflecting the ten-byte shift, two refer to the
error at `rsp+0x10` instead of +0x20, and two branch to the allocation
at Rust +0x2c0 versus target +0x2c1. The mnemonic sequences agree.
The compiler flag changes the table while preserving both code bodies.

### Functional verification and controls

[check.rs](check.rs) supplies actual ABI buffers to the same callback
source in a separate driver build. Of 361 prior interpreted vectors,
208 have lengths 64 through 4,000 and reported output length 128.
The earlier parser was a stub. Its successful rows become canonical
arguments with synthetic addresses, and a refusal uses bad padding.
All 208 agree in each of four tree/split-ring combinations, including
140 replies with exact gas and 128-byte payload, 47 lending refusals,
one unknown token, one invalid input and 19 gas refusals per layout.
Errors are compared by category. The driver also checks 0–63 bytes,
the 2,000-byte cap, exact gas and one less, one overflowing pair with
the other valid, and each argument byte changed before and at input gas.

The comparator rejects a redirected valid landing pad, both wrong drop
references, truncated table and text, a missing field, a wrong user GOT
binding, both corrupted ring witnesses and a low-bit change in each of
34 placed operands. No malformed target is executed.

## Reproduce from the repository root

Linux x86-64, Python 3.14.10, Capstone 5.0.7, pyelftools 0.33, Rust
1.95.0 with LLVM 22.1.2, llvm-dis 23.1.5 and system
`/usr/lib/libjemalloc.so` as recorded. Cargo uses the unprefixed
jemallocator feature and JEMALLOC_OVERRIDE to avoid a native allocator
build. Release, opt-level 3, overflow checks, ThinLTO, three binary
codegen units and one job. All builds and temporary data stay under
`work/i3918-step2-b/`. The two sequential candidate builds must
produce identical selected objects, relocations, metadata and helpers.
Replay checks the archived and fresh placements without relying on
path-dependent symbol suffixes. Only `--record` rewrites records.

```sh
p=research/work-items/RE-011-node115-i3918-step2-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/{position,store,check}.rs
python3 -B "$p/verify.py"
```

## Remaining gaps

The caller still uses a 0x148 frame versus 0x168, different register
allocation and different branch encodings. The user lookup models only
the outer tree and eager default. Error formatting, panic reporting,
allocator identity, arithmetic helper code identity in this build,
vtable data, CFA identity, real unwinding and whole-ELF placement remain
open. No chain, live data or production integration. Next test whether
the lifetime of the copied address across the reserve search accounts
for the 32-byte frame difference and the two displaced cleanup address calculations.
