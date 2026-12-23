# RE-001 — Resolve serialization inventory overlaps and two indirect methods

Part of #11362. This packet covers serialization, transport, consensus, node-runtime
and dependency ownership. Reference revision `979e2fa219541d989738686f494d3d5c00d0d557`.
The input is Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are original ELF virtual addresses. Static only. MIT for new files.

## Which inventory claims survive the scope check?

The historical [owner table](../RE-001-node115-function-owners/README.md)
uses the registry at `e78dd1f76b794a41b3b77e5f25d9bcb765a0904c`.
Its 639 multiply listed functions include 42 that intersect the
[codec inventory](../RE-005-node115-serialization-codec-closure/inventory.tsv).
The 42 FDEs cover 33,783 bytes. [claims.tsv](claims.tsv) retains each
extent, body digest, claimant list, scope, earlier state and allocation.

* **33 boundary rows.** Of 41 rows with serialization as an actual claimant,
  the [mapped scope](../RE-005-node115-serialization-mapped-inventory/inventory.tsv)
  marks 32 as registered elsewhere and one as a caller's composite boundary.
  Each lists exactly one other component. Suppressing these false claims
  reduces the historical multiple-claim count from 639 to 606 under this
  single filter. Of the 33, 29 had state `lead` and four were already settled.
  The boundary filter alone removes none of the 234 rows with state `open`.
* **Eight in-scope rows.** Seven have a serialization allocation under the
  codec inventory. They are two encoders and five decoders. The eighth,
  `0x542c500`, is a dependency-tagged generic encoder. Its allocation is
  `dependency:vendored-crates` even though the historical owner is serialization.
  The same dependency distinction affects boundary rows `0x5826f50` and
  `0x5828000`. The registry's component field allocates research effort for
  a dependency.
* **One owner-only row.** `0x2dd2980..0x2dd2bd7` was open between node-runtime
  and transport. Neither is the registered owner. It is absent from the old
  mapped serialization inventory. At `0x2e467ea`, decoder `0x2e466b0`
  passes through its incoming RSI to this decoder. At `0x26ff308`,
  transport entry `0x26ff210` instead supplies a stack address to `0x2e466b0`.
  The codec closure and the registered comparison both place `0x2dd2980`
  in serialization. This resolves the allocation for one historical open row
  without awarding a new window.

[sites.tsv](sites.tsv) records 97 decoded sites for the admission edges in
these 42 rows. `closure.Flow` replays register and stack provenance from
each caller's entry. The nine transport entries supply stack addresses at 30
sites. Another 64 sites pass an argument or its derived value. In the last
three, all inside `0x232d8b0`, the varint call is visible but its coder
provenance is unresolved. That allocation relies on the existing node-runtime
registration and explicit mapped boundary. In the provenance field, `L`
denotes the entry stack pointer and a signed byte offset, 1 and 2 are zero-based
incoming argument numbers (RSI and RDX), and the second array gives load
offsets or an interior address (a plus-prefixed hexadecimal displacement).
For example `0x26fea2f` supplies a stack address to `0x2ceaf00`, which
forwards RSI intact to `0x2cd79c0` at `0x2ceaf1a`.

The 337 codec allocations agree exactly with the reference registry, including
all 192 first-party serialization FDEs (101,429 bytes). Other
allocations must be kept separate from codec membership. The split outside
serialization is 70 consensus, 15 transport, 14 node-runtime, 32 vendored-crates
and 14 rust-core. These counts come from the machine-readable inventory and
can differ from older narrative totals. A call establishes codec use. The
component allocation uses the reviewed inventory and registry in addition.

## Which unknowns have a data reference?

The reference registry now has 1,701 aligned windows and seven extent
mismatches at the starts of the 2,357 historical unknowns.
[residual.tsv](residual.tsv) identifies the other 649 (764,392 bytes) and
retains the original reason for each. Of those, 216 have at least one
`R_X86_64_RELATIVE` pointer and 74 have one in `.data.rel.ro`.
A blank pointer list refers only to this relocation kind. The following
two entries formerly had no direct caller or owner.

| FDE | Data evidence | Inferred owner and role |
| --- | --- | --- |
| `0x16bf930..0x16bfa28` | Sole RELATIVE slot at `0x640a500` | `crate:anyhow`, `object_drop<hyper::Error>` |
| `0x16d4500..0x16d4503` | Slot 5 of all five tables starting at `0x640a4a0`, stride 48 | `crate:anyhow`, `no_backtrace` |

[Indirect records](indirect.json) show every pointer, TypeId and focused
instruction. All five tables fit the six-slot `ErrorVTable` in anyhow
1.0.86, `src/error.rs` (SHA-256
`a274234af662770340b237c9016beea2f94e7906f3fe69d0d78057929889f25b`).
The [existing TryFromIntError study](../RE-002-node115-anyhow-tryfromint/README.md)
identifies the same layout. Two neighbouring downcasts compare the
[String and &str TypeIds](../RE-002-node115-anyhow-downcast-typeids/typeids.txt).
Each slot 1 returns base + 56 with a specialized trait table, slot 2 returns
base with another table, and slot 3 compares a 16-byte constant and returns
base + 56 or zero. Slot 5 always returns zero (`31 c0 c3`). Its repeated
position, table shape and source role supply the evidence for that short method.

The table at `0x640a500` provides independent type evidence. Method `0x16d44c0`
returns `0x640a088` for an eight-byte object. Its Debug slot points to
`0x2e85b70`, where `0x2e85b8f` loads `0x62148d` with length 12
(`hyper::Error`). The boxed table `0x640a3d0` reports 64 bytes, alignment 8.
The slot 0 method tests the tag at +8, follows the object at +56, calls
an optional inner destructor at `0x16bf967`, and uses sizes 24 and 64 with
the same deallocator pointer `0x64df4a0` → `0x635de30`. Slot 4 drops the
front with size 64. Exact crate patch identity, the hyper TypeId as rebuilt
from source, other possible code references and helper closure remain open.

## Reproduce

Run from the repository root with Python 3.12.14 and Capstone 5.0.7
(tested on Darwin arm64). The reference registry is needed only for
`--registry`. The ordinary replay checks the historical tables, target and
recorded witnesses independently of later registrations.

```sh
p=research/work-items/RE-001-i11362-pair23-A-codec-owners
make fde-index
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The replay checks the target digest and the PC-relative FDE start and
size fields at every one of the 135,313 index entries. Its scoped data
flow covers only the recorded codec edges. Eight corruption controls
exercise changed scope, address set, FDE end, edge and argument provenance.
Seven further controls alter table slots or instructions. See
[offline.log](offline.log) and [registry.json](registry.json). The optional
registry replay parses one shard at a time, verifies 4,464 distinct target
body digests and checks allocations at historical unknown, multiply claimed,
proposed-move and codec starts. The cohorts overlap. A recorded comparison
mode describes registration status and gives no independent equality credit.

## Limits

This is a static allocation review. No candidate Rust build, normalization,
new match, progress gate, inventory overwrite or whole-node claim.
The registry still tags 1,277 of the original 1,442 derived-code proposals
as dependencies. The 165 other allocations agree with the proposals.
A registration or explanation of missing evidence alone cannot establish
the original source owner. The remaining inventory disagreements, sysroot
label attribution and nine missing component denominators keep #11362 open.
Next, test the other relocated unknowns against typed table entries and
verify the surviving overlapping component claims against their current
function inventories.
