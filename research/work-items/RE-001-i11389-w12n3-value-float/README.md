# RE-001 / #11389 / #3929: tuple value visitor rejects f64

Component: vendored Serde / rmp-serde. **Partial result; no gate or coverage
credit requested.** Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this new packet is changed. The coordinator snapshot is
`28db14324bba70fec04fd2692ad2adbec7958044`; no fetch, network operation or
captured-code execution was used.

## Bounded question and result

The previously unregistered complete FDE at **0x589fa50–0x589fac7** implements
Serde's default floating-point rejection for a tuple value visitor. A fresh
Rust instantiation matches its entire function outside five compiler-proven
relocation operands. Replacing those operands with the observed target
bindings matches every byte. This is observed-destination placement, **not
independently predicted linking**. The complete upstream helper bodies also
match after relocation normalization, with the Expected Display adapter raw
equal. Their transitive relocation closure remains open.

This is distinct from worker 3's earlier boolean visitor at 0x586ad10. Neither
that body nor its packet is used as an input. The reserved 0x3eca790 and
margin_tiers.rs are not investigated. Before selecting this target, the snapshot
registry (including every shard) had no overlap, and tracked evidence had no
`589fa50` spelling. Replay rechecks registry overlap when the registry exists;
the isolated replay requires no shared catalogue or historical git object.
Other queued workers' unpublished evidence cannot be ruled out.

## Observations

All coordinates are ELF virtual addresses, not runtime or Ghidra addresses.
`focused-input.json` pins the exact target digest, focused FDE bytes and six
relevant function records; it does not pin a changing shared catalogue.
`visitor.asm`, `caller.asm` and `result.json` retain disassembly and raw body
bytes. The visitor is a complete straight-line CFG ending in RET, with one
call and no local branches or LSDA. It records the f64 argument from XMM0,
constructs Unexpected tag 3, calls the error constructor and writes result
niche value 4 at output offset 40. These observations do not identify the
original successful tuple payload.

The compiler object's actual relocation fields are at offsets 32, 54, 76, 88
and 98, each four bytes with addend -4. No other bytes are normalized:

| Offset | Target binding | Independent semantic check |
| --- | --- | --- |
| 32 | 0x64b1e30 | Expected vtable: null drop, size zero, alignment one; dynamic pointer at +24 resolves to 0x5941c90 |
| 54 | 0x64dfed0 | GOT RELATIVE relocation resolves to Unexpected formatter 0x5c4f380; full FDE matches normalized source |
| 76 | 0x57a6f70 | Full Expected Display adapter is raw equal |
| 88 | 0x44f07a | Exact encoded `invalid type: …, expected …` formatting descriptor |
| 98 | 0x4892290 | Full rmp-serde Error::custom FDE matches normalized source |

The complete 25-byte Expected formatter matches outside its literal pointer,
and both source and target point to exactly `a tuple of size 2`. The
non-code table header, dynamic relocation, formatter and format descriptor
are checked, not discarded by a code mask. The sole found direct CALL is
0x4c23ebb in FDE 0x4c23c30–0x4c23efb; its instruction boundary and destination
are replay-checked. This establishes a local caller, not the transitive call
graph or absence of indirect callers.

## Independent implementation and assumptions

`src/main.rs` is independently authored MIT Rust. It instantiates licensed
Serde's tuple visitor through rmp-serde. The explicit layout witness
`([u64; 5], Four)` uses a four-variant repr(u64) enum. **It is not a recovery
claim for the original tuple types or positive tuple wire schema.** The witness
exists to reproduce the established failure-path ABI and default visitor;
matching the successful path is outside this packet.

Cargo.lock pins the locally available official dependencies (Serde 1.0.230,
rmp-serde 1.3.0, rmp 0.8.15 and their dependencies/checksums). Dependencies keep
their upstream licenses. These versions are build witnesses, not proof of the
original lockfile. Earlier exploratory Serde 1.0.228 and serde_json 1.0.151
build failures are retained in `unavailable-versions.log`. The final harness
has no serde_json dependency. No inferred unlicensed source or target bytes
are used as compiled source.

## Reproduce

From the repository root, with local cached Cargo dependencies, Rust 1.95.0,
Python, pyelftools and Capstone (versions in `versions.txt`):

```sh
python3 research/work-items/RE-001-i11389-w12n3-value-float/replay.py
(cd research/work-items/RE-001-i11389-w12n3-value-float && sha256sum -c MANIFEST.sha256)
```

Replay has no required arguments. It builds with `--offline --locked --release`
and `RUSTFLAGS='-C save-temps'`, opt-level 3, ThinLTO and overflow checks. It
runs only the authored harness, statically reads the authenticated target,
validates focused FDE bounds and compiler relocations, checks data bindings,
and compares full functions. Builds go into ignored packet directories.

`replay-root.log` and `replay-isolated.log` are actual fresh-build results at
two different absolute paths. The isolated root contains only this packet's
necessary source/input files and a copy of the authenticated target;
`two-path-check.txt` records the paths and identical complete reports.
There is no dependency on the earlier worker packet or external repository
source files. The optional registry freshness check is exercised at the real
root and intentionally unavailable in the isolated source/target-only root.

## Controls and validation

The authored harness tests zero, negative zero, smallest positive subnormal,
largest finite f64, both infinities and NaN. Each follows the expected floating
point rejection message. Successful A/D witness tuples exercise both ends of
the witness enum, and truncated f64 plus short/long tuple encodings are rejected.
These are offline public-source tests; no target behavior was executed.

The static comparator rejects one-bit changes at every target body byte,
each binding moved by eight, both one-byte boundary shifts, mutations at every
checked non-code byte and the wrong Expected vtable slot. Exact non-code
comparisons and full target digest checking are intentionally strict.

Passed: `make doctor verify` (`doctor-verify.log`), `make reproduce`
(`reproduce.log`), both complete offline replays, identical two-path reports,
manifest verification and `git diff --check`. The replay checks complete
helper FDE sizes as well as normalized helper bytes. Raw disassembly and all
normalization fields remain available for review.

Additional repository checks: the final `make verify` passed (see the raw
`repository-checks-partial.log.gz`). The broad `make test` run was deliberately
stopped during suite 59 of 3,221; no full-suite pass is claimed. Only processes
writing this packet's dedicated test log were terminated. All focused replay
controls completed before that additional run. `make catalogue-check` failed
with an existing stale `research/catalogue/byte-coverage.json`
(`catalogue-check.log`); shared/generated files were not changed or regenerated.

## Limits and next question

Application ownership is **unresolved**. There is no supportable exclusion of
bridge or DEX callers, so the assignment's outside-bridge/DEX acceptance
criterion is **not satisfied**. The original successful tuple types, source
version graph, indirect/transitive callers, helper transitive data/relocation
closure, unwind-program equivalence and whole-ELF identity remain open.
The evidence supports a new complete vendored failure-path function match,
not completion of RE-001, #11389 or #3929.

Next: follow the caller at 0x4c23c30 to an independently supported application
owner and recover its successful tuple payload before attributing this visitor
to any first-party subsystem.
