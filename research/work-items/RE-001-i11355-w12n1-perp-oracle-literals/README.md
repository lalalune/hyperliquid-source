# RE-001 / #11355 / #3929: Perp oracle serializer destination review

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component: assets (historical allocation, not newly proven ownership).
Base: `28db14324bba70fec04fd2692ad2adbec7958044`, coordinator/w12 snapshot.
Only this new packet is changed. No registration, numerical credit or gate request.

## Question and evidence

Recheck the rejected `0x53a7140` / `0x46af5c0` pair, each a complete
522-byte FDE interval. These are ELF virtual addresses, not file offsets.
The old retirement counts three differing data destinations using a fixed
64-byte read. This review uses the actual `lea rsi` followed by `mov edx, N`
arguments for all five literal sites and enumerates every immediate call,
short/long branch and RIP-relative operand across both complete bodies.
`target.asm` and `reference.asm` preserve full objdump output (trailing whitespace removed).
`inputs.json` freezes only the two source evidence records and the one retirement
record; replay does not require the old packet, historical git objects or a
mutable registry. The captured artifact remains the authority.

Observed results are in `expected.json`: literal bytes and lengths, all destination
pairs, FDE lengths and full-body hashes for distinct callees. The bodies compare
equal after zeroing only four-byte direct-transfer immediates and RIP displacements.
Short branch operands are preserved and their destinations must be instruction
boundaries at equal relative offsets. There are no indirect transfers or dynamic
relocations inside these two bodies. The checker fails on incomplete decoding.

## Reproduce

From repository root, with the authenticated artifact present:

```sh
python3 research/work-items/RE-001-i11355-w12n1-perp-oracle-literals/replay.py
make doctor verify
make reproduce
```

Python 3.12.3, capstone 5.0.7, pyelftools 0.33, GNU objdump 2.42;
Linux x86-64, static ELF inspection only. No target execution or networking.
The script locates the artifact relative to its own location, verifies its full
SHA-256, parses actual `.eh_frame` FDEs, checks original body hashes, decodes every
instruction, and compares the result to the retained JSON. `MANIFEST.sha256`
authenticates packet files independently. New checker and documentation: MIT.
Original artifact bytes are inspected as evidence, never transplanted into code.

## Controls and limitations

Positive controls: exact duplicate literal slices and corresponding local edges.
Negative controls: mutate the last literal byte, truncate a literal, mutate an
opcode outside the masks, truncate a body, reject unmapped and cross-section reads.
Boundary control: a mutation immediately after a literal is correctly irrelevant.
All controls run on each replay; none modifies the target file.

Equal full literal slices correct the old data objections, but do not establish
callee equivalence. Every distinct direct callee remains explicitly classified;
unequal extents reject exact copies, and equal extents alone never earn acceptance.
The checker does not assert semantic inequality from unequal machine-code bodies.
It does not prove recursive helper closure, runtime behavior, inferred type names,
source-build equivalence or whole-node equivalence. Register and memory-derived
application data are outside this static destination review. Existing source
labels suggest `PerpAssetInfoWithOraclePx`; no independent owner-table or vtable
proof is supplied here, so ownership is not promoted.

No new Rust reconstruction is claimed: inventing replacements for unresolved
helpers would not establish admissibility. Next question: establish the complete
helper implementations and their data dependencies before reconsidering this pair.

## Result

All five literal arguments match: `coin` (4), `szDecimals` (10), `oraclePx`
(8), `marginTableId` (13), and `marginMode` (10). For the three distinct-address
pairs, the first difference in the legacy 64-byte comparison is at offset
61, 51, and 10 respectively. Each lies outside the consumed slice.
This removes three false data objections for this previously unreviewed pair.

The full parent has 21 local branch edges, five literal sites and twelve call
sites. Eleven calls reach unequal FDE extents. The remaining pair,
`0x5a274e0` / `0x3c41440`, has equal 140-byte extents and masked bodies; its
three complete literal arguments match, but all three calls reach
`0x57cf860` (1201 bytes) / `0x41c6110` (1270 bytes).
The replay enumerates all destinations of this child as well. Thus the
corrected literal evidence does **not** make the parent an admissible exact copy.
No recursive-depth cutoff is treated as a successful equivalence result.

During checker development, an assertion that all distinct parent callees had
unequal extents failed. Inspecting the full equal-size child resolved that case
as above; the final checker explicitly preserves its destinations instead of
accepting or rejecting it solely by extent. This was an analysis-code assumption,
not a target failure. Initial `make doctor verify` completed successfully;
a subsequent `ls` for the absent previous packet caused that combined shell
command to exit 2. No previous packet was restored or repeated.

## Verification record

- `make doctor verify`: passed before edits; analysis ready, exact rebuild not
  ready; required native tools present, Ghidra absent, optional Rust 1.94.1 absent.
  Artifact authentication, imported-source pins and existing packet checks passed.
- `make reproduce`: passed; raw output in `reproduce.log`.
- Final no-argument replay: passed in `/home/user/jobs/1` and an isolated root at
  `/home/user/jobs/1/research/work-items/RE-001-i11355-w12n1-perp-oracle-literals/.isolated`.
  The isolated root contained only replay.py, inputs.json, expected.json and a
  copy of the authenticated artifact. Outputs were byte-identical (`cmp` passed);
  the temporary isolated tree was removed. Raw results are retained in
  `replay.log` and `second-path.log`.
- `make test catalogue-check`: the broad test run was deliberately terminated
  during file 7 of 3221, using only processes holding this packet's own output
  log. It is **incomplete**, not passed. Earlier files passed; see
  `repository-checks.log`. No test controls were disabled. Catalogue checking
  was then invoked separately; its raw result is in `catalogue-check.log`.
- Independent `make catalogue-check`: **failed** because the supplied snapshot's
  `research/catalogue/byte-coverage.json` is stale. No shared registry, catalogue
  or implementation was changed; regeneration is outside this packet-only task.
- Final packet manifest and staged/unstaged whitespace checks passed before
  commit. The broad-suite interruption and catalogue failure remain limitations;
  neither is represented as a successful repository-wide validation.
