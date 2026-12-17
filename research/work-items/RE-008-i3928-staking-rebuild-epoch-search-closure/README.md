# RE-008 #3928: close the epoch-search call in the active-validator rebuild

- Component: staking; node #115 Linux x86-64, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference checkout: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Scope: replace the **opaque epoch-search result** in the existing
  active-validator compiler candidate with a real, compiled search and bind
  its actual caller relocation. No shared registry, gate or production change.
- Original addresses below are link-time ELF VAs, half-open.

## Prior work and missing proof

`RE-008-node115-staking-identity-batch-3/probe.rs` reconstructs the caller but
its search body returns `black_box(Ok(0))`. Its masked caller match does not
prove that callee. `RE-009-i3928-staking-relocations-wave2-115` places the
search edge using separate foundation evidence; it does not replace the
placeholder in that source. `RE-001-node115-wrapped-key56-search` proves the
leaf's two-span rule, including its physical-slot-zero equality shortcut.
`RE-008-node115-staking-closure/i3928-duplicate-epochs` fixes a value model.
These results are credited, not claimed anew. The catalogue has no reference
seeds; the existing staking caller registration was inspected. This packet
adds a concrete same-build caller-to-search composition. The 283-byte search
already has foundation coverage; **no additional coverage credit is claimed**.

## Reproduce

From the assigned repository, offline, with rustc 1.95.0, Python, Capstone:

```sh
python3 research/work-items/RE-008-i3928-staking-rebuild-epoch-search-closure/replay.py --out work/replay-worker36
cmp research/work-items/RE-008-i3928-staking-rebuild-epoch-search-closure/comparison.json work/replay-worker36/comparison.json
```

Only newly compiled Rust test programs execute. The captured ELF is read as
static data. The replay authenticates its full digest, checks the prior MIT
probe's hash, replaces only its search function, and compiles two independent
rlibs with the recorded flags. `search.rs` is the authored replacement;
`checks.rs` exercises that same generated source. Generated sources, rlibs,
and complete negative-test logs remain under the requested ignored `work/`
directory. `comparison.json` retains original unmodified compiler bytes,
input hashes, compiler options and versions; `offline.log` is original output.
The existing MIT probe is reused by reference. Rust alloc/core retain their
upstream Rust licenses; no inferred private source is copied.

## Observations and comparison

The complete FDEs are caller `0x36c8430..0x36c8776` (838 bytes) and search
`0x4551810..0x455192b` (283 bytes). The helper decodes completely into 89
instructions; all direct branches land on decoded boundaries within the FDE.
It has no calls, RIP-relative data references or object relocations. Its
unmodified compiler body matches all **283/283 bytes** on both builds.

The caller's actual `R_X86_64_PLT32`, addend -4, at offset 190 now names the
same build's `alloc::collections::vec_deque::VecDeque::binary_search_by`
monomorphization. Original call `0x36c84ed` resolves to `0x4551810`. No
synthetic byte placement or target-byte transplantation is used. All
**826/826 non-relocation caller bytes** agree; raw equality is **829/838**.
Exactly three four-byte call operands are excluded from that qualified count,
at offsets 190, 580 and 679. Every original destination is checked separately.
Only the first callee is closed by a raw-body comparison here.

The other edges remain explicitly unclosed: `tree_step` compiles to a five-byte
wrapper versus the target iterator's 553-byte FDE `0x37c5530..0x37c5759`;
`drop_error` is the old 11-byte opaque diagnostic placeholder versus the
842-byte FDE `0x36dae30..0x36db17a`. Their destination checks do not close their
implementations. Their wrapper/dependency chain is not counted as identity.

## Positive, negative and boundary checks

4,794 search cases enumerate sorted multisets of length 0–5 over 0, 2^63 and
u64::MAX, spare capacity 0–2, every requested physical head, and six probes.
The independent oracle enumerates logical positions and uses the actual split
only for the binary-backed pivot-equality exception. It checks exact duplicate
positions and miss insertion gaps, rather than membership alone.

18,900 caller checks compose real search with both ring/tree outer maps and
ring/tree member maps, empty and 1/2/3/12/33-member stores, wrapped buffers,
exact/missing/full-width epoch queries, and 20-byte signer comparisons with
changes at bytes 0, 15, 16 and 19. These are synthetic owned fixtures.
The old index-zero placeholder fails these tests; a first-equal search mutation
also fails (ordinary assertion failures, exit 101). All 283 single-byte search
corruptions fail raw equality; three redirected original call operands fail
the destination checks. Both release object builds produce the same comparison.

## Limits and next question

The new observation is a concrete compiled callee edge, not an integrated
node or complete action implementation. Logical interpretation assumes valid
owned sorted containers and normal allocation. Duplicate reachability in
production is unknown. Rust's native VecDeque/BTreeMap instances validate the
composition tests; arbitrary pointer layouts, malformed containers, allocation
failure, full diagnostics, unwind behavior, external callers and whole-ELF
identity remain outside the claim. No target execution or emulation occurred.
Next close the actual tree iterator dependency and the two diagnostic paths
without substituting result-producing callbacks.

`make doctor verify` was launched with verbose output in
`work/worker36-doctor-verify.log`; final status is recorded in validation.txt.
An initial unbounded pull has not returned; a bounded fetch of origin main
returned exit 124 after 30 seconds. Latest-main freshness is therefore unproven.
