# #3921 Slice B: two-payload append helper at 0x2b7f4e0

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Agent: bx_f8vypmgd_agent-4. Source baseline: `480561a7b4`.
Scope: one complete FDE `[0x2b7f4e0, 0x2b7f5a2)` (194 bytes), inside Slice B.
This is a **partial semantic reconstruction, not a byte match**. No registered
window or acceptance gate is changed. The mapped inventory lists this address
only as a bracketed residual, so first-party Info-API ownership remains a lead.

## Observations

`target.asm` preserves the full bounded objdump output. `records.json` preserves
raw bytes, the FDE extent, instruction anchors, helper identity and compiler mismatch.
Addresses are unrebased ELF virtual addresses. Static parsing only; no captured
code, networking, private fixtures or chain actions are executed.

- RDI addresses two adjacent 152-byte payloads. Each begins with an eight-byte
  tag followed by 144 copied bytes. RSI addresses three words: a length pointer,
  an intermediate count, and an output pointer. These are storage descriptions,
  not recovered Rust type names.
- The first payload is copied if its tag is unsigned `<= 0x8000000000000002`.
  The second is copied unless its tag is `0x8000000000000003` or
  `0x8000000000000004`: the wrapping addition followed by unsigned `jb` excludes
  exactly those two values. These predicates are not interchangeable over u64.
- An append writes `7` at slot +0, the payload tag at +8, and 144 bytes at +16.
  Slots have stride 712. The remaining 552 bytes of each slot are untouched.
- The first append increments the word at capture +8. The second increments
  only a local count. The final count is always written through capture +0,
  including when neither payload is copied. This differs from updating capture
  +8 twice or omitting the final write on the empty path.
- Both indirect calls resolve to GOT slot `0x64df508`, whose dynamic relocation
  names `memcpy@GLIBC_2.14`. There are no referenced literals or jump tables.
- A direct call at `0x233ca16` in FDE `0x233c970` was confirmed by instruction
  disassembly after a byte-pattern search. That caller is outside Slice B and
  is not reconstructed or credited here. This packet does not claim exhaustive
  incoming-edge discovery or establish the caller's ownership.

## Source model and negative result

The MIT `harness/` is a dependency-free experiment, not an integrated node crate.
It names the storage records `Payload` and `Capture`, uses explicit raw-pointer
writes, and documents its validity/non-overlap preconditions. These types and
preconditions are modeling assumptions; the original Rust ownership model,
valid tag domain, response variant meaning and caller capacity guarantees remain
unknown. Boundary tests exercise initialized values including possibly invalid
original-type tags; they validate the modeled predicates, not node behavior.

Rust 1.95.0 `-O` produces 191 bytes versus 194 in #115. Register allocation,
branch layout and constant construction differ. Two independent object builds
agree; the threshold variant differs and fails the boundary matrix as expected.
No bytes are patched or placed, no operands are imported into the compiled
object, and no relocation mask is used to claim a match. The model's two memcpy
relocations do not establish whole-function equivalence.

Tests cover 100 pairs of boundary tags, nonzero starting count, untouched output
prefix/suffix and slot tails, payload order, both count destinations, and layouts.
The static verifier rejects 15 instruction-anchor corruptions. Test execution
is source-only. There is no runtime differential comparison against the node.

## Reproduce

From the repository root, with installed Python, binutils and Rust 1.95.0:

```sh
python3 research/work-items/RE-015-i3921-slice-b-pair-append/verify.py --rebuild --self-test
(cd research/work-items/RE-015-i3921-slice-b-pair-append && sha256sum -c MANIFEST.sha256)
```

`offline.log` holds the build, positive tests, expected failing variant and
comparison results. Scratch objects and executables live under ignored
`work/i3921-pair-append/`. `--write --rebuild` regenerates records after a deliberate
source change. The input digest and real `.eh_frame` extent are checked each run.

Next question: identify the original validity domain and capture ownership from
the caller before choosing enum/iterator types and attempting compiler identity.
The full Info-API denominator, polls, drops, data and whole-ELF gates remain open.

Repository checks: `make verify`, `make reproduce`, byte-window overlap check,
and `make catalogue-check` passed. The broad `make test` run was deliberately
stopped during file 12 of 3094; no full-suite pass is claimed. Its partial raw
output and completed checks are in `repository-checks.log`. The initial missing
submodule checkouts were restored at their pinned commits without changing gitlinks.
Raw objdump whitespace is retained in `target.asm`.
