# RE-008 / #3928: identify the mid-VA user-state writer without false twin credit

Component: staking. Assigned Slice B, bx_wcpz3wf6_agent-3.
Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline: `def486ab1b`. Scope: this packet only. No registry or gate changes.

## Bounded question and observations

What does the unregistered complete FDE `0x3c38c90..0x3c38dea` encode,
and can the existing low-VA UserState source establish its identity?
The staking mapped inventory labels it only `c_staking_cgu_fde_0x3c38c90`.
Both the root byte registry and every shard were checked for existing coverage.
The verifier authenticates the ELF and parses the actual .eh_frame extent.

Focused objdump disassembly establishes these operations:

- Read a u64 at input +0 and a dword at +8. The container length counts
  nonzero values independently, giving zero, one or two entries.
- Select map/array length writer using serializer byte +11.
- If the u64 is nonzero, optionally emit key `b`, then write its unsigned value.
- If the dword is nonzero, optionally emit key `l`, then pass input +8 and
  the four-byte name `Time` to the newtype serializer.
- Propagate writer errors at every stage; success uses the result niche
  `0x8000000000000004`.

`records.json` preserves every operand, literal and original helper address,
plus unmodified source bytes and full raw difference offsets. Focused raw
disassembly is retained in `disassembly.txt`. The literals
resolve to `0x7b9b3b` (`b`), `0x7b9af7` (`l`) and `0x459f78` (`Time`).

## Rust reconstruction and withheld identity

The committed crate reuses MIT source and pinned dependencies from
`RE-008-i3928-staking-user-times` at the baseline revision. Its UserState
contains a zero-skipped Wei balance and an omitted-when-None Time value.
The observed byte shape supports this interpretation. It does not establish
that this target instance uses the same concrete output writer type.

Two independent clean Cargo builds reproduce the complete 346-byte candidate.
Its 310 non-relocation bytes equal the target; all nine compiler relocation
fields remain zero in candidate.bin. No operand is placed or copied from the
node. Three fields reference equal literals. The six call sites bind to five
mid-VA helper destinations different from the low-VA instance. The report
compares the two sets of full helper FDE extents and body hashes.

**Accepted matches: zero.** A masked comparison alone would hide unresolved
writer monomorphization and helper equivalence. Rule (h) prevents registering
this candidate as a match. The source signature uses `Serializer<&mut Vec<u8>>`;
that remains an experimental candidate, not an asserted target type. The
chrono serialization contract likewise remains dependent on the unresolved
newtype helper. No original-source or whole-component identity claim is made.

## Evidence

Change types: non-ui

Test results: `verify.py --rebuild` builds twice with cargo/rustc 1.95.0,
release overflow checks, 16 codegen units, PIE relocation model and LLVM
import-instr-limit 45. It rejects every single-byte non-relocation corruption,
checks all literal contents and one-to-one symbol destinations, and compiles
a literal variant changing `l` to `L`. The negative variant demonstrates why
code comparison alone is insufficient. Offline Rust tests exercise independent
omissions, zero/max amounts and named/compact encodings. These test the source
candidate, not captured node execution.

Proof of change: the previously unnamed FDE is now tied to a concrete encoding
hypothesis with reproducible byte evidence and explicit callee counterevidence.
`records.json` retains `accepted_match: false`; no byte-window row is added.

Runtime logs: `offline.log` contains build, comparison and offline test output.
Only the source candidate tests execute. Node analysis is static.

```sh
python3 research/work-items/RE-008-i3928-staking-user-writer-mid-115/verify.py --rebuild
CARGO_TARGET_DIR=work/agent3-user-writer-tests cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-008-i3928-staking-user-writer-mid-115/Cargo.toml
```

Next step: reconstruct the concrete writer specialization behind `0x3d517e0`
and `0x41a0380`, including their buffer/error behavior, then rebuild this caller
with that specialization and prove its callee bindings. The full staking
function denominator, data/vtable closure and identity gate remain open.

Repository checks: `make doctor`, `make reproduce`, byte-window overlap check
and `make catalogue` passed. `make test` was started but interrupted during
file 8 of 3443; full-suite success is not claimed. The candidate Cargo suite
passed both tests. Final `make verify` and `make catalogue-check` outcomes are
reported separately in the change summary.
