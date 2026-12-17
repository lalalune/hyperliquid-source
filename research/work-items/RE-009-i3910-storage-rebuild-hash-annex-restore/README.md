# RE-009 / #3910: restore annex recovery and complete its seeded hash helper

Component: storage (RocksDB dependency path, not first-party ownership).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator snapshot `b659f4b9e`; recovered source/evidence revision:
`e112c85533ae9ae07e049bed31fa07c5b08ce5a4`. No gates or registries changed.

## Drift and bounded increment

The clean assigned checkout was switched to `codex/next-ten-6` from the supplied
coordinator reference. Its storage crate lacked both the prior hash-annex file
and its export; the prior packet was absent too. This addresses the explicit
priority to repair previous-packet drift. The old independently authored MIT
Rust is restored to `src/node115-db/src/block_reader/hash_index.rs`, with its
original library export, without reverting other storage changes.

The new increment factors the complete seed-parameterized helper into public
`hash_with_seed`. Previously only the annex's fixed 397 seed was implemented.
The restored `key_hash` calls the complete helper with 397. A compiler-produced
full-symbol comparison and 1,548 independently generated seeded reference cases
are new; restoration itself is not credited as a new binary finding.

Overlap inspection covered current storage source, storage component ownership,
RE-009 README address mentions, and the digest-specific seed catalogue (empty).
No current hash-annex Rust recovery was present. Prior seed-independent hash
observations are retained as provenance, not claimed again.

## Evidence and ownership

`observations.json`, `selected.asm`, `static.py`, `checks.rs`, `reference.cc` and
`reference.sha256` are byte-for-byte copies from the saved commit. Original
README, replay, source hashes, validation and verification outputs are retained
with `prior-` prefixes. Those are historical records, not current pass claims.
The original failed-negative controls and unresolved exception edge are preserved.

The complete helper FDE is ELF VA `0x61c34a0..0x61c3525` (133 bytes), authenticated
by the target digest and indexed `.eh_frame` FDE in static replay. At `0x61c34b2`
`xor eax,edx` consumes the third SysV parameter as the seed; callers at
`0x612caca` and `0x612ce6c` pass the annex seed. Whole words use little-endian
loads, and remaining bytes use signed byte extension. This is ordinary table
lookup hashing. It is not a cryptographic primitive or a signing operation.

`target-hash.asm` and `candidate.asm` retain complete bounded disassemblies.
`comparison.json` records body hashes, all direct CFG transfers and exact extents.
Each branch target is an instruction boundary. Both bodies have no calls,
indirect transfers or RIP-relative data operands. The Rust function section has
no relocations; target ELF relocation tables have no entries inside the helper.
This only closes the leaf's local call/data/relocation accounting, not callers,
whole-ELF or enclosing object layout. The prior annex static replay separately
revalidates 11 FDEs and six direct call edges.

## Replay and exact checks

Run at repository root, with the supplied installed Linux tools and no network:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-hash-annex-restore/replay.py
sha256sum -c research/work-items/RE-009-i3910-storage-rebuild-hash-annex-restore/MANIFEST.sha256
```

Replay authenticates source dependencies, rechecks static target observations,
compiles the licensed vendored RocksDB reference, runs restored tests in debug
and optimized overflow-checked modes, rejects nine compiled annex mutants,
and runs existing storage library/index/restart tests offline with two jobs.
Then `compare.py` tests lengths 0 through 257 across six seeds: zero, one, 397,
2^31, UINT32_MAX and the multiplier. Deterministic high-bit keys cover all tail
lengths, word boundaries, and empty input. Both debug and optimized Rust pass
1,548 cases against the public C++ helper (output digest in comparison.json).
Two extra mutants (ignoring seed, replacing XOR by addition) must compile then
fail assertions. Original framing tests retain zero/truncated/oversized annex
and all bucket-byte corruption/boundary controls. No target executable is run.

The Rust ABI comparison wrapper accepts pointer/length/seed, then calls the real
slice-based source helper; it requires a valid readable slice and is only an
analysis artifact. Compiler: rustc 1.95.0 (59807616e 2026-04-14), edition 2024,
opt-level 3, panic abort, one codegen unit, object emission. Two builds produce
identical objects. No masks, patches, body truncation or source transplants.

## Results, failures and limits

One complete candidate is compared with one complete target FDE: **0 raw-equal,
0 normalized-only, 1 extent mismatch**. Rust emits 277 bytes; target emits 133.
The mismatch is retained, not normalized away or registered as identity credit.

Current raw focused output is `validation.txt`; `verification.txt` records
repository checks. `make doctor` reports analysis-ready, exact-rebuild-not-ready.
`make reproduce` passes. Baseline and final `make verify` fail at the pre-existing
packet digest mismatch for `src/clearinghouse/src/margin_tiers.rs`; this out-of-scope
file is unchanged. The full suite/catalogue remain coordinator-owned. An early
replay reached its not-yet-written comparison script and failed with ENOENT;
the completed replay was rerun successfully, with the failed tail preserved in
`verification.txt`. No failure is represented as a passing repository check.

Assumptions: allocation success; native pointer inputs valid; x86-64 byte order
and signed tail loads; licensed reference is supplemental to authenticated
machine instructions. No C++ exceptions, allocator ABI, unwind, full SST Get,
iterator collision fallback or whole-node equivalence is implemented or claimed.
The annex safe parser adds documented Rust bounds guards. Next unresolved
question remains binding the iterator's collision fallback and restart seeking
to the existing data-entry reader. No full-scope completion gate is requested.
