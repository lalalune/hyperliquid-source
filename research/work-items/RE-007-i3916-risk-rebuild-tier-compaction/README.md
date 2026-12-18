# RE-007 #3916: complete margin-tier compaction CFG recovery

Component `risk`; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `1f0f5564caf627047973d7736eff1c40ec380767`.
New MIT candidate/checks are confined to this packet. No shared code or gate changes.

## Result and novelty

Complete function **0x3d9a120..0x3d9a219**, 249 bytes, has an independently
compiled 249-byte Rust candidate with **238/249 raw bytes equal** and a complete
instruction/CFG bijection after bypassing one unconditional jump per body.
This closes the complete-function static equivalence gap of the earlier
`RE-001-i11391-w12n23-risk-avx` holdout. That packet retained 221/186-byte
mismatches and a nonmatching 249-byte diagnostic; it did not prove this CFG
bijection. The existing snapshot-load packet established compaction semantics;
those semantics and its ownership finding are not claimed as new discoveries.

**Zero fully raw-equal functions; one complete CFG-equivalent candidate.**
No byte masks, target-byte transplantation, synthetic instructions, relocation
placement or instruction emulation are used. No whole-function raw identity,
new registered coverage or acceptance milestone is claimed.

## Evidence and ownership

All addresses are original ELF VAs. The full artifact digest is checked before
parsing. Actual target `.eh_frame` FDEs establish the 249-byte helper and the
294-byte margin-table map builder `0x3cc5bd0..0x3cc5cf6`. Its decoded direct
call to the helper is rechecked; the call bytes and address are retained in
`observations.json`. Prior snapshot-load evidence connects this builder to
custom and built-in margin tables. This is a typed risk call-path attribution,
not a generic adjacent-code claim. Complete caller ownership is not reconstructed.

`focused-inputs.json` pins only the selected inventory record, empty seed
record and full target digest. The current registry/shards were checked for
an existing comparison at the helper address; none was found. The earlier
AVX and snapshot-load packets were inspected. No registered or pinned source
file is modified or consumed by replay, including reserved margin_tiers.rs.

The helper compares unsigned 64-bit keys in 40-byte rows, swaps the later
32-byte payload into the retained row when keys agree, compacts unequal rows,
and updates Vec length at +16. Capacity/pointer at +0/+8 are preserved.
Only adjacent duplicates coalesce, and the last payload wins. Sorting belongs
to its caller. The independent candidate expresses this with Vec::dedup_by
and payload swapping, using the licensed installed standard library. Payload
words remain opaque: no financial interpretation or stronger TierRow type is
inferred from this match. Valid owned Rust Vec storage is an ABI precondition.

## Complete comparison

The compiler object's `compact` symbol extent, section extent and source FDE
all equal 249. There are zero code relocations, calls or RIP-relative data
operands in either body. Local branch targets must be instruction starts.
Both bodies decode completely. Replay checks a bijection of all reachable
non-jump instructions, identical non-branch instruction bytes, identical
conditional mnemonics and both ordered branch successors. The sole direct
jump is followed transparently; a visited-set check prevents jump cycles.
Every decoded instruction is accounted for; the only unreachable bytes are
the same three-byte alignment NOP at offset 0x6d, checked exactly.

The target has `jmp 0xf4` at offset 0x68 and `mov [rdi+16],rsi; ret` at 0xf4.
The candidate has that return block at 0x68 and `jmp 0x68` at 0xf4. The exit
branch at 0x98 redirects accordingly. These are all eleven unequal bytes.
The instruction mapping is retained in `observations.json`; neither graph
is executed. This certificate assumes ordinary single-threaded function
semantics: it does not equate instruction addresses, timing, sampling,
exception PCs or whole `.eh_frame`/ELF metadata.

Three build recipes are rebuilt twice, sequentially, with rustc 1.95.0 / LLVM
22.1.2, opt-level 3, overflow checks on, one CGU, panic unwind, baseline x86-64
and AVX disabled. Default lowering is 221 bytes (extent mismatch). Disabling
SLP gives 249 bytes with 130 raw equal; additionally enabling LLVM ext-TSP
block placement gives the 238-byte agreement and complete CFG proof. These
are reconstruction flags selected after static inspection, **not evidence
of the original compiler configuration**. All three full compiler bodies,
hashes and exact flags are preserved. Exploratory unsuccessful flag and
cold-path variants are retained in `experiments.tsv`; the cold-path hint is
not present in the final candidate.

## Reproduce and controls

From repository root, no arguments, networking or captured execution:

```sh
python3 -B research/work-items/RE-007-i3916-risk-rebuild-tier-compaction/replay.py
(cd research/work-items/RE-007-i3916-risk-rebuild-tier-compaction && sha256sum -c MANIFEST.sha256)
```

Requires installed rustc 1.95.0, Python, pyelftools and Capstone; versions are
recorded in tools.json. There are no Cargo dependencies, mutable registry
hashes, historical Git objects or machine-specific source paths. Temporary
compiler output is removed automatically. Only new Rust test executables run.

Four optimized Rust tests cover all 9,841 ternary-key sequences through length
eight, every key bit, zero/max endpoints, empty/singleton/all-equal sequences,
run boundaries through 1,024 rows, unsorted nonadjacent duplicates, distinct
four-word payloads, pointer/capacity preservation and idempotence. The oracle
selects final indices of adjacent runs without swaps or deduplication.
Three compiled mutants (keep-first, reversed equality, one-word payload swap)
fail those tests. The CFG comparator rejects 67 separate instruction-opcode
corruptions and both truncated/extended extents. These are static comparator
controls, not malformed allocation or target runtime tests.

Root and two isolated absolute-path replays copy only this packet plus the
artifact at its repository-relative path. Logs retain each result. `make doctor
verify` and `make reproduce` are recorded separately. The repository-wide
baseline verifier already fails on a stale digest for
`src/node115-base/src/l1_map.rs`; no prior packet or shared file is repaired or
bypassed. The coordinator owns the full suite/catalogue and shared updates.

## Remaining gaps

The original epilogue placement is still unmatched, as are source types beyond
the observed opaque layout, caller/container integration, upstream sort,
complete unwind metadata and whole-component identity. Boundary tests execute
the reconstruction only. Next recover the compiler/source distinction that
places the epilogue at the target offset, preserving the full CFG certificate.
