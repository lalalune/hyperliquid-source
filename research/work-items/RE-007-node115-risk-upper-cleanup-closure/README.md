# RE-007 #3916: three upper-half cleanup closure leads

Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision: `9b586d10f9c485955900a6d3ecd642e29024d891`.
Component allocation: risk; slice: FDE starts >= `0x3800000`.
Intended files: this packet only. No acceptance gate or registry edits.

## Bounded question and observations

Three of the newer risk inventory's `lead-called-only-by-risk` functions are
cleanup paths, rather than unidentified arithmetic. All addresses below are
ELF virtual addresses. `records.json` pins whole-body hashes, exact `.eh_frame`
extents, incoming instructions and every outgoing call/tail call.

| Complete FDE | Bytes | Incoming call | Observed operation |
| --- | ---: | --- | --- |
| `0x3da3bd0..0x3da3c0c` | 60 | `0x44713b0` in `0x446c200` | Loads count at +16 and pointer at +8; calls `0x3d96a20` once per element, advances pointer by 648, decrements count until zero. Zero skips the loop. |
| `0x3cf0a00..0x3cf0a5f` | 95 | `0x3c0da65` in `0x3c0c8b0` | Conditionally releases buffer at +200 with size `(qword at +192) << 5`; then, unless dword +56 is 2, conditionally releases buffer at +104 with size `(qword at +96) << 5`. Both capacities skip zero and `0x8000000000000000`. |
| `0x3cf4c10..0x3cf4c9c` | 140 | `0x3c0da4d` in `0x3c0c8b0` | Same two-buffer cleanup, with an additional zero test of the incoming RSI; zero returns without reading the object. |

Both buffer routines use GOT `0x64df4a0`. Its ELF RELATIVE relocation binds
exact FDE start `0x635de30` (`_rjem_sdallocx`, already identified in the registry
as native-libraries). They pass EDX=0. The loop calls exact FDE start
`0x3d96a20` directly. Its existing registration labels it `drop_in_place::<S185>`;
that label is supporting context, not independent source-equivalence proof.
No callee implementation is credited by this packet.

The caller Locations are independently checked against the binary:
`0x4470bad` -> `0x648bbe0` -> clearinghouse.rs:1903:96 and
`0x3c0d6c3` -> `0x64766c0` -> spot_clearinghouse/cl_trait.rs:400:14.
A complete `.text` rel32 search, followed by instruction-boundary checks,
finds the same sole caller FDE for each lead. Vtable-derived and dynamically
computed references remain outside that search's completeness claim.

## Inferences and denominator consequence

The 60-byte routine is consistent with a slice/Vec element-drop loop. The
other two are consistent with cleanup of optional/niche-encoded vector fields,
including a guarded variant. The original Rust types, vector ownership,
meaning of the RSI guard and whether each body is compiler drop glue remain
unresolved. Their first-party risk ownership is **not** established by having
only risk callers. Keep these 3 FDEs / 295 bytes as unresolved cleanup leads;
do not remove them from a denominator or add first-party byte credit.

This resolves their control-flow family and five outgoing edge bindings. It
does not reconstruct their source. Rule (g): no claimed compiled windows,
placed bodies or node-derived source operands. Rule (h): no masked operands;
each observed edge is checked directly against the target. No stdlib/helper
bytes are credited to risk. No new windows are registered; overlap checks
before and after packet creation report no overlapping registered windows.

## Reproduce and controls

Run `python3 research/work-items/RE-007-node115-risk-upper-cleanup-closure/verify.py`.
Python 3.12.3, capstone 5.0.7, numpy 2.3.5; static reads only. The verifier
reuses the existing inventory's ELF/FDE parser and exhaustive rel32 scan.
`disassembly.txt` retains the complete decoded ranges and original bytes.
Eight negative controls reject changed bounds, digest, an interior callee,
a different valid callee, GOT binding, caller instruction site, stride and
an omitted outgoing edge. `offline.log` holds the actual result.

Implementation, two clean Rust builds and Cargo tests: not applicable to this
static closure packet; no Rust source/build result is claimed. Full-component
identity and the three source reconstructions remain open. Next: recover the
648-byte element type and the two optional buffers' owning type, then compile
real drop glue with independently established layouts and helper bindings.

## Repository validation at the reference revision

`make doctor`: analysis ready, exact rebuild not ready. `make reproduce`: pass.
`make verify`: target signatures and imports pass; then fails on the pre-existing
`RE-001-i11358-w11n11-metadata-content-gate/repository-test.log.gz` manifest
digest mismatch. `make catalogue-check`: fails on pre-existing stale
`research/catalogue/byte-coverage.json`. Raw logs are retained here. Neither
failure is repaired by changing unrelated evidence or claiming a passing gate.
`make test` was launched; its full 3,443-file suite is not a completed result
for this packet. The packet-specific verifier passed on two independent runs.
