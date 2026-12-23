# RE-002 · #11390 / #3929 · Three HttpConnector future destructors

Can the size of the outer future account for the two fixed differences in
each of three partial `rust-core` windows? Yes. The two bytes encode the
offset of the outer state byte. The same independently compiled drop glue
matches all three complete extents after placing the object relocations.

- Component `foundation`, dependency `rust-core`. Linux x86-64 node #115 only,
  `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial paired main `c6a201f3d929ab621c6d81e0a853e1f9382fce58`. The shared
  checkout moved during research. Final validation ran at
  `f4e5fbc811a78e03a8e687943a2c8276e93a1d5f`. The initial and validation
  revisions have the same three partial candidates. Seed list empty.
- The [prior census](../RE-002-i3929-harness-same-extent-census/census.json)
  records 171, 787 and 1142 use one body at offset 37905.
  [Earlier Hyper work](../RE-002-hyper-dns-caller/README.md) already
  reported a successful secondary drop comparison at `0x174d9c0`. Both
  positive builds there record the same body hash and relocation shapes
  as this probe. This packet independently rebuilds the body, verifies the
  other two placements and checks all three sets of destinations and unwind
  records. The [TLS caller study](../RE-002-tls-override-call/README.md)
  retained 158-byte destructor attempts and both allocation sizes.

## Binary observations

All addresses are ELF VAs. Ends are exclusive. Each row uses its own decoded
FDE, direct cleanup call, table relocations and poll method.

| Drop range | Caller start | Direct call | Vtable | Poll | LSDA |
|---|---|---|---|---|---|
| `0x15a9c50..0x15a9d51` | `0x15d0660` | `0x15d0966` | `0x63ff730` | `0x159d600` | `0x17e198` |
| `0x174d9c0..0x174dac1` | `0x16d7df0` | `0x16d824a` | `0x640e908` | `0x17457f0` | `0x19cd5c` |
| `0x2aa31b0..0x2aa32b1` | `0x294f1a0` | `0x294f4a6` | `0x6446298` | `0x2a64e20` | `0x257fe8` |

Each caller zeros stack future +0xe98, passes 0xea0 to the allocation
slot `0x64df480` and memcpy slot `0x64df508`, and loads the table address.
The table holds size 3744 and alignment 8. RELATIVE slots at +0 and +24
select drop and poll. Each poll reads +0xe98 and +0x122 and tests +0x123.
Each drop starts its state read at +7 with `0f b6 87 98 0e 00 00`.

**Interpretation.** Outer state 0 releases the Arc at +0x58 then the
initial URI at +0. State 3 drops the nested future before releasing the
Arc. Inner state 0 selects the URI at +0x60. States 3 and 4 select distinct
child destructors at the same payload address +0x128, clear +0x123 and
release the URI at +0xc0. Other outer states return. The helper identities
follow the existing compiled comparisons and earlier Hyper symbols.

## Implementation and comparison

[probe.rs](probe.rs) is an independent MIT compile-only model. Rust generates
the two async state machines, Arc decrement, cleanup paths and vtable.
Opaque captures, a one-byte cleanup guard, explicit out-of-line destructors
and unresolved Rust hooks model only the observed layout and call boundaries.
The child storage sizes and URI niche are code generation choices. The
original field types, meaning of the flag and exact fork remain open.

| Per 257-byte window | Raw equal | Outside 12 fields | Placed |
|---|---|---|---|
| Registered body and small control | 215/257 | 207/209 | Fixed mismatch |
| New compiler body | 217/257 | 209/209 | 257/257 |

Only the modeled largest suspended payload changes from 386 to 430 u64s.
The small build reproduces the entire old unplaced body and a 3392-byte
vtable size. Bytes +10 and +11 change from `38 0d` to `98 0e` when the
outer state moves from +0xd38 to +0xe98. The three windows total 651/771
raw, 627/627 outside fields and 771/771 placed. No raw-equal window.

Object RELA offsets are decimal, each four bytes with addend -4. Placement
uses destination plus addend minus field VA. No other text masks.

- GOTPCREL 70, 160, 239 use `0x64dfd80` → `0x2e8a280` (Arc slow drop).
  200, 253 use `0x64df4c0` → `0x1680cab` (panic in cleanup).
- PLT32 85, 130, 192, 211 select URI drop. 97 and 111 select resolve
  and connect drop respectively. All nine distinct local destinations are
  in [records.json](records.json). 247 selects `0x63f0a50`, whose jump slot
  names `_Unwind_Resume`. Replay rechecks the registered helper bodies.
- Each complete 72-byte FDE agrees after placing the CIE distance, PC and
  LSDA references. The shared 32-byte CIE at `0x103d604` agrees using
  personality slot `0x64efa28` → `0x5cad7b0`. All 60 object exception
  table bytes agree at each target LSDA pointer. Adjacent table boundaries
  are unmeasured. Metadata adds no text credit.

## Reproduce

From the repository root on Linux x86-64 with installed rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Python 3.14.10
and Capstone 5.0.7. Initial focused disassembly used GNU objdump 2.47.
The verifier compiles serially in temporary subdirectories of
`work/i11390-pair-a/` with one codegen unit. Direct rustc, no Cargo graph,
link, captured execution or network. Optional `--record` regenerates the
body, records and candidate. Default replay checks them byte for byte.

```sh
p=research/work-items/RE-002-node115-i11390-pair-a
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --edition 2021 --check "$p/probe.rs"
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) records the tested revision, versions,
commands and passing checks. Two full objects were byte-identical. Replay
rejects shifted starts, missing fields, changed landing pads, shifted LSDAs
and all 771 single-bit changes, one per target byte. Swapping resolve and
connect passes a mask-only comparison and fails placement in each window.
The coordinator owns the repository-wide checks. Live PR status was
unavailable offline. No submission, registry edit or gate request.

Proof of change: [body.bin](body.bin) contains only the unplaced compiler
section. [candidate.json](candidate.json) proposes replacements under the
three existing IDs with the original negatives retained. No new denominator.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
include the static comparison, target bytes, original differences, xrefs,
compiler relocations, helper pins and exception records. The modeled helper
and poll functions are outside the comparison. Recursive closure, exact
source, runtime behavior and whole-ELF identity remain open. Next compare
the two shorter polls at `0x159d600` and `0x2a64e20` against a Hyper build
that also emits this destructor.

## Recheck after independent registration

The independent Hyper connector build now owns all three windows. Checking
the live compiler body as the original negative control fails because its
two state-byte offsets already match. The replay first compares all three
live bodies and their twelve field positions, kinds, widths and addends
with the new probe, then uses each retained prior candidate for the original
two-byte discrepancy. The registered dependency remains vendored-crates.

[Offline replay](registered.log) at `78c6921a92e7a019048e91da591d918cfe9e1784`.
The original raw results and negative controls are retained. No new bytes
or acceptance credit.
