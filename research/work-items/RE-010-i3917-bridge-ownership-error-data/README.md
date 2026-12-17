# RE-010 #3917: complete source-backed bridge error objects and enum tables

- Component: bridge event decode ownership; Linux x86-64 node #115 only.
- Artifact: `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
- Status: complete bounded **data-object comparisons**, with fresh Rust builds;
  partial code comparison, no full helper or bridge identity claim.

## New question and overlap

The preceding worker packets identified the returned and temporary error pointers
but deliberately left descriptor content and source identity unresolved. This
packet compares all six complete compiler-emitted descriptors, their relocation
records and all referenced string bytes. It also compares both complete six-entry
switch tables to compiler-generated PC32 entries, rather than inferring their
contents only from target success stores.

`git log --all`, current component/catalogue records and every registry shard were
checked. The three I/O destructors already have full code matches in
`RE-002-node115-wave20-alloc-drop-link`; they are excluded. The two 548-byte
wrappers already have relocation-qualified source candidates. The six-arm
ownership and truncated-map control flow are prior worker results and receive
no new credit. `RE-002-node115-rmp-tuple-number-reader` previously identified one
returned descriptor (`0x64622f0`); its meaning is corroboration, not discovery.
The new result is the complete source-backed data closure across the three
bridge pairs and the two compiler-derived switch objects. Seed catalogue has no
inferred reference-address candidates. No shared registry or gate is edited.

## Evidence and interpretation

Addresses are original ELF VAs, with exclusive code ends. `observations.json`
contains six actual FDE/LSDA identities, full-body hashes, descriptor xrefs,
original data bytes, relocation destinations and comparison counts.
`selected.tsv` retains original instruction bytes for every descriptor xref in
these six fully linearly decoded bodies. It is not a full dump or a CFG proof.

| Wrapper FDE | Identifier host | Returned/EOF descriptor | Temporary descriptor |
|---|---|---|---|
| `0x17b2160..0x17b2384` | `0x1a8b7e0..0x1a8bec9` | `0x641ccb0` | `0x644b120` |
| `0x2f3e1b0..0x2f3e40a` | `0x3204ab0..0x3205199` | `0x64622f0` | `0x648f540` |
| `0x478e610..0x478e834` | `0x4af2d60..0x4af3449` | `0x6497718` | `0x64b0270` |

Each compiler descriptor is a complete 24-byte STT_OBJECT/section with one
`R_X86_64_64` relocation at offset zero, length 27 at +8, and final word 37
at +16. Each target object has exactly matching raw bytes and one
`R_X86_64_RELATIVE`, symbol zero, at its pointer field. Its addend resolves to
all 27 bytes of `failed to fill whole buffer`. All six pointer destinations are
retained. Target pointer words are **zero in the file**: treating them as loaded
addresses would read unrelated data. The reader now requires allocated,
file-backed VA membership and resolves the actual dynamic relocation.

The object size is established by the compiler symbol and referenced target
layout, not a fabricated target data symbol. These are six separate objects
with equal content; their runtime addresses are not interchangeable identities.
The public-source `Read::read_exact` test ties the message to
`ErrorKind::UnexpectedEof`. The compiler data establishes the current final-word
encoding 37; this is not proposed as a stable public Rust ABI.

Fresh compiler tables have six PC32 relocations back to the source function.
For slot offset `p` and compiler addend `a`, `a-p` predicts the target-local arm
offset. Placing the table at its observed VA predicts all 24 bytes without
reading target entries to choose the offsets. All 12 destinations are instruction
boundaries and begin with the corresponding `9 | (variant << 8)` success store.
Thus these two tables bind the public-source event declaration order to the
already established target arms. The complete table bytes and arm offsets are
in the observations.

## Source, replay and controls

From repo root, offline:

```sh
python3 -B research/work-items/RE-010-i3917-bridge-ownership-error-data/replay.py
(cd research/work-items/RE-010-i3917-bridge-ownership-error-data && sha256sum -c MANIFEST.sha256)
```

Default replay writes only fresh scratch builds under ignored `work/worker31/`.
It authenticates #115, pinned input sources, and the existing MIT allocator ABI
fixture. No captured node code is executed or emulated. `--record` is the explicit
maintainer-only evidence regeneration mode. No arguments are needed to replay.

`probe.rs` independently declares the known six unit events; Serde/rmp-serde
supply their licensed generic implementations. Cargo.lock pins the real graph:
rmp 0.8.14, rmp-serde 1.3.0, serde/serde_core/serde_derive 1.0.229.
The repository's existing allocator ABI fixture is reused by hash and is not
credited as new logic. The tests use the system allocator. Production probe is
compiled but not executed. Only two independently authored Rust tests execute:
short-read lengths 0..3 versus exact width 4, and enum errors including all six
truncated count cases, empty input, a valid name, and map counts zero/two.
These validate source behavior; they are not target executions or new behavioral
coverage claims for previously established target paths.

Build: rustc 1.95.0 (`59807616e`), release opt-level 3, overflow checks enabled,
ThinLTO, 16 codegen units, save-temps, path remapping, at most two build jobs.
Python 3.12.3, Capstone 5.0.7, pyelftools, repository ELF/FDE readers.
The locked build is repeated from a fresh scratch directory by each replay.

Checks compare 144 descriptor bytes, six complete 27-byte string references,
and 48 table bytes. All 1,398 controls are enumerated by the replay loops:
306 descriptor/string byte mutations, six shifted string pointers, 48 table byte
mutations, two shifted table bases, 1,016 non-relocation instruction mutations,
and 20 omitted relocation fields. The unmodified target is the positive control.
Mutations occur in memory after authentication. No target or tracked input is
modified. Output and verification records accompany this packet.

## Negative results and remaining gaps

Initial rmp 0.8.15 probe: 545 bytes. Pinning the repository's rmp 0.8.14 produces
548 bytes; a dependency resolution attempt first failed because `paste` was not
in the selected vendor directory, then used the existing licensed vendored paste.
No network download or source patch was used. A no-LTO probe also produced 548
bytes; a one-codegen-unit probe did not retain a standalone wrapper. None matches
the middle wrapper's complete 602-byte extent. These unsuccessful experiments
are not included in any equality denominator.

First evidence collection mixed production and test objects and failed with
`one complete source wrapper`; test and production outputs now use separate
scratch directories. The original exploratory ELF reader also rejected LLVM
bitcode with `Magic number does not match`; the final reader checks ELF magic.
These tooling failures did not become target mismatch exclusions.

Both 548-byte target wrappers agree with the fresh complete source function on
all 508 bytes outside ten real four-byte ELF relocation operands. Those 40 bytes
per wrapper remain unresolved for code identity. Observed target bindings are
recorded as xrefs only: **no linked code bytes are manufactured** and no raw-equal
function claim is made. The source `any_inner` and destructor instances also have
different extents from the target instances, so transitive helper closure is
explicitly absent. No complete FDE/LSDA byte identity is asserted.

`make doctor verify` and `make -j2 reproduce` passed; logs/hashes are recorded in
`verification.txt`. Full suite/catalogue validation remains coordinator-owned.
No source implementation, older packet, imported data, registry or gate changed.
Next question: reproduce the 602-byte wrapper's complete compilation context,
then resolve its code operands and enclosing event-record field callers.
