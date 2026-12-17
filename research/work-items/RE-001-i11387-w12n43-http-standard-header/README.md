# RE-001 #11387 / #3929: standard-header lookup ownership

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: RPC transport dependencies / foundation. All addresses
below are ELF virtual addresses, before load bias. Base snapshot:
`28db14324bba70fec04fd2692ad2adbec7958044` (coordinator/w12).
Only this new packet is changed; no registry, gates or shared implementation edits.

## Bounded result

The previously unregistered leaf `0x2e542f0..0x2e5430e` implements an ordered
standard HTTP header-name lookup compatible with `http 0.2.12`'s
`StandardHeader::as_str`. The independently authored Rust `header_name`
reproduces the complete 30-byte instruction sequence outside two resolved
RIP-relative displacements. All 81 indexed strings and their lengths agree
with the target. This supports function ownership, **not an exact version pin**.

The adjacent registered `StandardHeader::from_bytes` body ends at this leaf's
start; `parse_hdr` begins at `0x2e54310`. `focused-inputs.json` retains only
those two records, the HTTP inventory record, and the empty overlap result.
A search of existing packets found this address in the residual-twin census
and as a preceding function's end, not an earlier lookup-ownership packet.
The earlier worker-43 extensions merge packet at `0x2e55800` is separate.

## Observations

`target.json` pins the body, FDE bytes, both table addresses, every selected
string address/length/value, and six incoming direct calls. Replay authenticates
the full target before parsing it, locates the FDE through `.eh_frame_hdr`,
and decodes that FDE and its CIE with pyelftools. Its range is exactly 30 bytes.
The complete disassembly is in `offline.log`.

The input is a byte-sized discriminant in `dil`. The leaf loads a length from
`0x619c28 + index*8` into `rdx`, sign-extends the relative string offset from
`0x619eb0 + index*4`, adds the table base, and returns the string pointer in
`rax`. The first and final entries are `accept` and `x-xss-protection`.
No branch or helper call exists inside the leaf. The finite valid input domain
comes from the source enum, corroborated by all 81 target entries; the leaf
itself does not validate an arbitrary byte.

The six recorded E8 callers are checked against instruction boundaries by
fully decoding their enclosing FDE ranges. They establish incoming edges only;
this packet makes no claim about callers' ownership or complete semantics.

## Licensed source and independent reconstruction

The repository-local official source is
`research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor/http-0.2.12/src/header/name.rs`.
`headers.json` pins its full hash and the ordered tuple subset.
`source-excerpt.txt` preserves the relevant original line numbers, public macro
and tuple declarations. Both upstream license files are retained. The excerpt
is MIT OR Apache-2.0; the independent Rust probe and replay are MIT.
No source download, cached credentials or external service is required.

The probe uses an explicit byte enum and a match returning static strings.
It does not reproduce the original reference-argument expression: the observed
optimized ABI carries the enum value directly. The ABI and enum ordering are
inferences supported by code and data. The checked numeric adapter and invalid
input handling exist only in the test harness, not as claims about the target.

The build is direct `rustc --edition=2021 -O -C panic=abort probe.rs`; it has no
external dependencies or fabricated Cargo graph. The pinned compiler is
1.95.0 (59807616e). This experimental compiler configuration is not claimed to
be the target's complete build configuration. Python, binutils, Capstone and
pyelftools versions are recorded in each run.

## Comparison and controls

Raw code differs. Only displacement bytes at offsets 3..6 and 18..21 are
normalized, and their actual referenced data are then resolved independently
in both ELFs. No instruction opcode, enum offset, scale, return or extent is
masked. Tables contain relative offsets, so raw table offset bytes are not
expected to match; each resolved string and length must match at the same
index. The leaf has no unresolved helper, vtable or external-call closure.

Three genuinely compiled alternatives are retained in replay output:
uppercase header spellings, reversed header discriminants, and standard HTTP
method names. All produce the same 30-byte instruction shape; all fail ordered
data comparison. Thus code shape alone would falsely identify ownership.
These are ownership discriminators, not neighboring-release experiments.

Offline Rust tests check all 81 target-derived values, both valid endpoints,
and all 175 invalid byte values through the harness-only checked adapter.
The comparator additionally rejects one-bit changes at every unmasked code
byte, both referenced-address displacements, a table length, a signed string
offset, a string byte, a truncated body, and a wrong artifact digest. No target
instruction is executed. No generated machine bytes are used as Rust code.

## Replay and validation

From repository root, with the authenticated target present:

```sh
p=research/work-items/RE-001-i11387-w12n43-http-standard-header
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor verify
make reproduce
git diff --check
```

The replay has no required arguments. It compiles into a temporary directory
inside `.scratch/`, executes only its newly compiled Rust tests, and deletes
the temporary builds. It verifies the packet manifest when present.
`checks.log` preserves the repository checks. `offline.log` preserves the
initial comparison. `isolated-a.log` and `isolated-b.log` preserve fresh replays
from copies of only this packet at two distinct absolute paths. For these
copies, set `NODE115_ELF` to the original authenticated target's absolute path;
no source outside the packet is needed. The target is read-only shared input.
The reproduction procedure for the isolated copies is `python3 "$p/isolation.py"`
from repository root. It writes new logs only under `.scratch/`; the committed
logs retain the actual initial runs and `isolation.log` records their two paths.
Both isolated logs were byte-for-byte identical.

Actual checks passed: `make doctor verify`, `make reproduce`, the no-argument
root replay, both isolated replays, Rust tests in each build, all negative
controls, packet manifest verification, and `git diff --check`. Doctor reports
analysis ready but exact rebuild not ready; optional Ghidra and rustc 1.94.1
are absent. Neither is needed for this static packet. The shared verifier
reports one pre-existing grandfathered manifest row with no committed file;
this packet does not change that row.

## Limits and next question

This is a complete leaf/data comparison, not whole-crate or whole-node identity,
an exact `http` version discriminator, an original source recovery, or a runtime
target test. Other releases and private forks may have the same table. Compiler
paths and linked placements can change raw code without changing this result.
There is no numerical coverage credit or milestone change. The broader
#11387/#3929 dependency graph, features and exact source revisions remain open.
A next task can test this ordered table against independently available licensed
neighboring releases to determine whether it discriminates any release boundary.
