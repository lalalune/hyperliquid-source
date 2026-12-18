# RE-001 / #11363 / #3929: anonymous short-key field dispatch

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component allocation: foundation, **semantic owner unresolved**. New independent
MIT Rust and static evidence only. No shared source, registry or milestone edits;
no numerical coverage credit requested.

## Question and scope

Can the previously unregistered complete leaf at ELF VA
`[0x1838680,0x1838722)` and its 50-entry relative jump table at
`[0x4abdb4,0x4abe7c)` be rebuilt and compared without masking operands?

Yes, for the explicit candidate input domain described below. The complete
162-byte function and 200-byte table match after all 51 actual compiler object
relocations are resolved. This is a new comparison, not the prior worker's
SettleOutcome dispatch. Both the current HEAD and supplied coordinator snapshot
had no overlapping registered windows. Their revisions and focused existing
inventory observations are retained in `base-commit.txt` and `prior-records.json`.
The checkout was dirty from prior untracked work, so the existing branch was
preserved as directed. No fetch, pull, reset, cleanup, or existing file edit was
performed. The independent Rust file uses only the standard library; no existing
manifest-pinned implementation was changed or imported.

## Observations

All addresses are ELF virtual addresses; `observations.json` also records file
offsets, section membership, exact bytes and per-region digests. The focused FDE
record covers 162 bytes; replay checks its raw length, CIE reference, pcrel start
and extent. The disassembly completely decodes that extent. All direct branches
stay within the leaf, the table resolves to internal instruction boundaries,
all paths end in a return, and there are no calls or external tail transfers.
This supports treating the extent as a complete leaf, not merely an unwind seed.

The first comparison tests 64-bit input length against 1. Otherwise the second
comparison tests the low 32 bits against 2. One-byte keys use an unsigned range
check after subtracting `0x43`, followed by a signed 32-bit table displacement
relative to `0x4abdb4`. Every slot (including all repeated defaults) is listed in
`offline.log` with input byte, entry address, signed displacement, destination
and field result. Two-byte keys compare `ln` and `no` directly.

| Key | Field byte |
| --- | --- |
| ln | 0 |
| R | 1 |
| C | 2 |
| P | 3 |
| t | 4 |
| no | 5 |
| f | 6 |
| r | 7 |
| a | 8 |
| s | 9 |
| other keys within candidate domain | 10 |

Each path writes field byte at output offset 1, then tag byte 9 at offset 0.
These are observed bytes, not an established enclosing enum or serializer ABI.
The names `short_field` and `field` are inferred descriptive labels. Existing
focused ownership records explicitly leave the semantic owner open.

## Independent Rust, domain and comparison

`dispatch.rs` contains independently written byte-slice patterns. The compiler
generates the table; it contains no original machine-code bytes, table offsets,
or manually encoded instruction constants. `replay.py` resolves each compiled
`R_X86_64_PC32` relocation with `S + A - P`, placing the complete text and table
at their observed addresses. All 51 relocations are retained in the raw log.
There are no masks, padding, truncation or synthetic byte transplantation.
There are no external helper or constant relocations in this leaf. Unwind bytes
provide extent evidence only and are not claimed rebuilt.

**Explicit assumption:** the Rust function is unsafe and requires input length
at most `u32::MAX`. An `assert_unchecked` communicates precisely this precondition
to the compiler. The target's observed 32-bit second comparison motivated this
restricted candidate; the caller's guarantee has **not** been established.
Within this domain, the independent slice dispatch has the observed semantics.
Outside it, no Rust behavior equivalence is claimed. The function must not be
substituted into an integrated node until its caller and real output layout
are independently established. Tests validate their lengths before calling it.

The ordinary unrestricted byte-slice candidate emits 163 bytes and fails the
complete comparison; replay retains and rechecks that negative result. String
patterns and explicit length-selection variants were also tried and did not
match; those experiments did not justify instruction edits. An exploratory
long-key leaf at `0x1867690` likewise produced nonmatching source forms and is
not included in this packet's comparison claim. No inferred source ownership
or exact original Rust spelling is claimed for any experiment.

## Reproduce

From repository root, with the authenticated target present and installed
rustc 1.95.0, Python 3, pyelftools and capstone:

```sh
python3 research/work-items/RE-001-i11363-w14n45-short-field-table/replay.py
```

No required arguments, historical Git objects, shared crate, Cargo registry,
network, services or captured executable invocation are used. Compiler flags
and tool versions are printed in `offline.log`. Temporary builds are under
ignored `work/` and removed on exit. Only freshly compiled independent Rust
tests run. GNU disassembly and relocation exports strip trailing whitespace.

A second replay ran from `work/w45-short/isolated-longer-root`, containing only
a copy of this packet and a hardlink to the authenticated target in its expected
relative path. `isolated.log` is byte-identical to `offline.log`. It can be
repeated by copying the packet into any isolated repository root with
`artifacts/node/115/hl-node`, changing to that root, and running its replay.

## Validation and limits

Two Rust tests cover all 256 one-byte inputs, all 65,536 two-byte inputs, empty
input, lengths 3 through 1024, prefixes and appended NULs. These test the new
implementation, not execution of captured code. Exact static comparison is the
link to #115. Replay checks full artifact identity before reading observations,
rejects a one-bit corruption at every compared byte, four length-corruption
controls, all 51 incorrect relocation values, a wrong compiled field result,
and the unrestricted source candidate. Table targets are decoded instruction
boundaries; repeated entries remain individually checked.

`make doctor verify` passed before implementation. Doctor reports that complete
rebuild provenance and Ghidra remain unavailable. `make reproduce` passed.
`make catalogue-check` fails on the preexisting stale shared byte-coverage JSON;
that file is not regenerated under the packet-only scope. Final packet manifest,
repository verify, isolated replay and whitespace results are retained in the
validation log. No unsharded full test suite was run, as directed.

Remaining gaps: caller/type ownership, proof of the input-length bound, full
output/result layout, integration, rebuilt unwind metadata and whole-node ELF
identity. Next bounded question: follow callers to establish that bound and
identify the enclosing field visitor before integration. This packet closes
only the stated code/table comparison, not the full #11363 or #3929 task.
