# RE-012 #3921: resolve the account time field helper

Component: info-api, account response encoding. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `3da44d33cb7282d6ea50c9f5c32e0e9973ab20de`.
Fetched main: `a3b36188d87ce1d2586de20425b261b58850664f`; inspected without
merging. Existing account-links and prior evidence remain intact.
MIT analysis; existing Rust harness/dependency authorship and licenses remain.

## Result and scope

The account-links packet left serialize_entry<str,u64> at
`0x2ebf720..0x2ebf8ac` unequal. This packet places its nine compiler relocation
fields and obtains **396/396 raw-equal bytes**, up from 366/396. No masks,
new function coverage, gate changes, or whole-program identity claim.
This is a new static placement of an existing compiler artifact, **not a fresh
compiler rebuild**. The attempted offline rebuild failed (validation.txt).

The result resolves the helper used by ClearinghouseStateApi's unsigned time
field, including its panic path. Its three direct function dependencies
already have exact compiler comparisons: escaped-string contents (552 bytes),
u64 output (434 bytes), and RawVec reservation (142 bytes). Replay verifies
these complete bodies and hashes, not merely their prior labels.
Those 1,128 helper bytes are prior work, not newly recovered bytes.

## Evidence and method

Addresses are original ELF VAs; file offsets are derived from PT_LOAD.
Actual FDE ranges come from tools/fde_extents.py, not seed comments. Complete
Capstone decoding validates internal branch destinations for the measured
helper, its disjoint binding witness and its account caller. The seed catalogue
has no inferred-address seeds. Catalogue helper identities are snapshotted in
helpers.json so future registry updates cannot silently change this replay.

The caller at `0x2f140c5` calls the measured helper. Independent witness FDE
`0x2ebb830` supplies the literal, Location and panic GOT operands at
instruction offsets 194, 201 and 213. Bindings are selected before reading
the measured body. This extends the disjoint-context method in
RE-002-node115-json-map-entry-payloads-link. It is not a blind discovery claim:
original instructions and previous findings were available during research.

Location `0x6460c08` contains a zero on-disk pointer relocated by
R_X86_64_RELATIVE to `0x449ad3`, a 59-byte source filename, line 641 and column
42. The filename is /home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs
(an artifact literal, not local personal state). Panic GOT `0x64df730`
has RELATIVE addend `0x1680e60`, a validated FDE start. This validates the
panic destination and metadata association, not the panic implementation.

The unlinked source body and its recorded ELF relocations come unchanged
from RE-001-i3925-vaults-json-u64-entry. Its MIT harness uses public serde_json
1.0.154, rustc 1.95.0, ThinLTO, 256 CGUs, overflow checks and x86_64 Linux.
inputs.json pins the harness, lockfile, prior body/records and helper files.
Only nine declared PC32/PLT32/GOTPCREL fields change; no original
instruction bytes are copied. comparison.json records every binding.

## Reproduce and checks

From repository root, with Python 3, pyelftools and Capstone installed:

```sh
bash research/work-items/RE-012-i3921-info-api-rebuild-time-helper/reproduce.sh
```

This only reads the captured artifact. Transient outputs go under work/.
validation.txt gives commands, tool versions and the offline build failure.
Replay rejects 396 individual code-byte flips, nine shifted relocation
placements, two shifted boundaries, a signed-writer substitution, and 16
mutated Location metadata bytes. The signed writer has a 474-byte FDE instead
of the expected 434-byte u64 writer; identical map-entry shape alone cannot
identify unsigned semantics. No target or compiler harness is executed.

## Limitations and next question

The fresh build is blocked by missing offline cc 1.14.0. Repository inspection
found some matching vendored dependencies but not a complete replacement set.
No lockfile changes or dependency downloads were attempted. A coordinator with
the complete cache can rerun the exact locked build in validation.txt;
fresh two-build provenance is not supplied here. The successful comparison
uses the prior compiler-produced body and recorded relocation geometry.

The coin helper remains unequal in account-links. Abstract account/position
payload types, transitive helper behavior, allocator behavior, unwind-program
identity, full data integration and whole-ELF equality remain open. Next resolve
the coin helper or replace the account probes with concrete typed Rust.
Full-suite/catalogue validation and any shared registration remain coordinator
work. No existing source file or generated registry is edited.
