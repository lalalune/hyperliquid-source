# RE-015 #3929: STATIC_CONFIG assets arm to filtered-record iterator

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: constants caller edge into the provisionally assets-attributed producer. No ownership reassignment.
- Base: `120f09890`; resumed unfinished files on `codex/verified-round8-45`. Available origin/main inspected: `862c4a7a0`. Final fetch result is in `offline.log`.
- Claim: observed machine semantics and independently authored MIT Rust candidate. Candidate is **unmatched**; no registered bytes, denominator or gate changes.

## Bounded question and overlap

The chunk-transfer packet leaves producer leaf `0x3914880` unresolved. This packet follows its call to `0x3db6290` and resolves the latter's iterator `0x37c1d50`, including its exhaustion protocol and delegated helper. The earlier collection and chunk-transfer packets establish the STATIC_CONFIG gate; the dedup packet (`46c45038c`) treats a downstream helper, not this iterator. The latest-main search for `37c1d50` in Rust, Python, work-item READMEs and window registries found no implementation or semantic packet. Residual ledgers already list the address; that is not new coverage. The catalogue scopes constants to static network/build configuration and naming; its seed catalogue has zero inferred address seeds. Assets is an allocation inherited from earlier evidence, not a recovered original crate/type name.

## Original evidence

All ranges are half-open original ELF VAs. The resolved initializer chain is `0x64e0918 -> 0x64f06c0 (STATIC_CONFIG) -> 0x17785f0`; both entries are `R_X86_64_RELATIVE`. The original consumer loads the first slot at `0x4478a23`. The replay authenticates those relocations, complete caller FDE hashes and these direct edges:

`0x44789d0 -> 0x3d9c150 -> 0x3ebda40 -> 0x3914880 -> 0x3db6290 -> 0x37c1d50`.

The new helper's actual FDE is `0x37c1d50..0x37c1efc`, **428 bytes**, file offset `0x37c0d50`, without LSDA. Its unwind-index next-start bound is `0x37c1f00`; the extra four bytes are excluded. `observations.json` retains the complete compact helper disassembly, direct CFG edges, FDE/CIE identifiers, five caller ranges/hashes and selected caller instructions. Every decoded direct branch in the helper targets an instruction boundary inside its FDE. There is exactly one direct call, at `0x37c1e93` to `0x37c5ba0`.

Observed behavior:

1. RDI is the output pointer, RSI the mutable iterator state. The helper does not read entry RDX. State word 0 selects representation: 2 uses two contiguous runs, otherwise it delegates to `0x37c5ba0`.
2. The runs use cursor/end pairs at state `+8/+16` and `+24/+32`. Equal cursor/end exchanges the pairs, including when both are exhausted. A selected cursor advances by **72**. For a run record, key is at `+0`, tag dword at `+8`, and a tested qword at `+24`. Zero qword skips the record. Tag 2 also skips it. All other tag values are opaque here.
3. The delegated call returns a key pointer in RAX and payload pointer in RDX. A null key means exhaustion. Its qword test is payload `+16`, tag at payload `+0`, and remaining copied payload at `+4..+64`. Key and payload need not be adjacent. After a skipped delegated result the helper reloads the representation tag, permitting a transition to the run branch.
4. Success copies the key and 60 payload bytes, then writes the tag at output `+8`. Exhaustion writes **only** that tag with value 2 and returns the output pointer; other output bytes remain unchanged. The quantity-like name is inference from the nonzero predicate, not an established domain type.
5. Caller `0x3db6290` first passes its entry RSI and stack output `rsp+0x28` to this helper; RDX is state+72. It reads the tag at `rsp+0x30`. Exhaustion produces a three-word `[0,8,0]` collection header. The later call at `0x3db6432` uses a copied stack state and again tests the output tag against 2. Its output-record loop advances by 72. The leaf supplies a separate stack output and state to this caller at `0x3914a11`. These argument/return reads establish the iterator-to-consumer edge rather than relying only on call proximity.
6. The external fallback's complete FDE `0x37c5ba0..0x37c5dc4` is already registered as `node115-w20-sysroot-mono-37c5ba0`. Replay rechecks its 548 source bytes against the authenticated target and existing source digest. No additional fallback credit is claimed; its original tree type and full behavioral closure are not inferred from equality alone.

## Independent implementation and comparison

`helper.rs` implements the established filter/run behavior using an explicit 72-byte record and cursor. It leaves `tree_next` external. Rust 1.95.0 (`59807616e`), edition 2024, library object emission, `opt-level=3`, `panic=unwind`; no Cargo dependencies. Exact flags, versions, source and object digests are in observations. Two fresh object builds in separate temporary output directories are equal. The entire candidate symbol is **324 bytes versus target 428**, so this is an extent mismatch, not aligned identity. No truncation, transplanted bytes or normalization masks are used. No target instructions are executed.

`tests.rs` supplies a synthetic delegated iterator and tests only the new Rust. Nine tests cover layout, exhaustion preserving untouched output, run swap/advance, nonadjacent delegated key/payload, delegated exhaustion, delegated unwind propagation, representation transition, quantity boundaries (1, high bit, maximum), and 6,144 combinations of five-record filters and all six splits between runs. They validate consequences of the reviewed instructions, not differential target execution. Valid aligned input memory, nonoverflowing ranges, disjoint output and valid delegated pointers are preconditions. Corrupt pointers and invalid Rust enums are not accepted-input claims.

The static checker rejects 58 one-bit operand mutations in the helper and 26 in caller instructions after bypassing only digest validation for those local instruction checks. It also rejects a one-byte-short and one-byte-extended helper. These controls test checker sensitivity; they do not prove arbitrary corruption detection or equivalence of the entire candidate.

## Replay and validation

From repository root, with no arguments:

```sh
python3 -B research/work-items/RE-015-i3929-constants-ownership-assets-filter-next/replay.py
```

Paths derive from the script location. The checker uses Python 3.12.3, Capstone 5.0.7 x86-64 detail mode, pyelftools and repository `fde_extents`; it authenticates the complete ELF before inspecting ranges. It compares regenerated observations exactly, builds only the independent Rust and runs its tests serially. Temporary files are created and removed under ignored `work/`. No network, captured binary execution or service is needed. `MANIFEST.sha256` covers authored packet files.

`make -j2 doctor verify`, `make -j2 reproduce`, focused replay and `git diff --check` passed. Verbose make logs remain under `work/worker45/`; compact actual results are in `offline.log`. Full suite/catalogue remain coordinator-owned. Initial discovery printed false matches inside compressed hex dumps; the overlap search was narrowed to source, README and registry files. A lookup of the dedup packet on this older branch found no file; reading it via its existing Git commit succeeded. Neither affected validation. Final fetch and retry both failed with an existing `.git/shallow.lock`; the lock was left untouched. Available origin/main remained `862c4a7a0`; freshness beyond that tip is not claimed.

## Remaining gaps

This resolves one executable helper in the existing constant-to-assets caller chain, not all of producer leaf `0x3914880`. Original domain names, the full 152-byte input to 48-byte outer record transformation, allocator/growth/cleanup semantics in `0x3db6290`, tree iterator integration and unwind behavior of the target remain open. Rust ABI and valid cursor memory are explicit assumptions. Full helper/data/relocation closure and whole-ELF identity are unproved. Existing constants and whole-component denominators are preserved; no gate is requested.

Next bounded question: reconstruct the collection allocation and unwind cleanup surrounding the two filtered-next calls in `0x3db6290`, retaining the unmatched filter comparison as such.

## Fresh replay of #3929

The original libtest summary in `observations.json` ends in `0.00s`.
Two additional roots reported `0.01s` with identical nine test names, results,
totals, object SHA-256 and complete comparisons. The replay now pins the
original report by digest, writes each fresh raw result to
`work/assets-filter-next-fresh.json` and compares all fields except the
terminal decimal seconds of the libtest summary. A malformed time, changed
test or changed object still fails. Neither byte comparisons nor the negative
extent result receive any new mask or credit.
