# RE-010 #3919: recover funding collector destruction

- Component: exchange; Rust Vec drop glue dependency.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `2d65fbbc2` on `codex/verified-round7-20`.
- Precommit fetch: `6668ecc36`; both catalogue candidates still unmatched,
  and no intervening edits to this packet or the settlement crate.
- Claim: complete compiler-produced destructor comparisons with a declared
  external allocator boundary. No whole-node identity or gate change.
- Independently authored MIT Rust; std/alloc retain their upstream licenses.

## Missing proof and overlap

The latest-main catalogue has same-extent **unmatched** candidates for
`0x36da130` and `0x38f4f10` (IDs `node115-i3929-hse-36da130` and
`node115-i3929-hse-38f4f10`). Each has 14 nonrelocation mismatches: 106/120
nonrelocation bytes agree. Their proposed ark-ec nominal labels do not establish
ownership semantics. The actual funding mapper calls both helpers on cleanup.
This packet supplies the missing independently compiled ownership shape and
closes those 14 mismatches in each body. Coordinator owns any catalogue update.

`git log --all` and prior worker commits `f7c2a2df3`, `8c966af70` and
`a8bd657d6` were inspected. The last packet recovered borrowed result views and
explicitly left owning collection destruction open. It is preserved on its
prior branch; this packet neither copies nor edits its code. Existing
`record-unwind` describes the single user's record allocation; `serial-collection`
traces successful transfer. Neither supplies this two-level Rust destructor
comparison. Existing source and evidence pins are preserved. The seed catalogue
has no inferred seeds. No new inventory/literal interpretation is involved.

## Original evidence

Coordinates are original ELF VAs; these text file offsets equal VA minus 0x1000.
Replay reads actual `.eh_frame` FDEs and requires exact extents:

| Function | Exclusive end | Length |
| --- | --- | --- |
| `0x36da130` | `0x36da1b0` | 128 |
| `0x38f4f10` | `0x38f4f90` | 128 |
| Serial mapper `0x3914040` | `0x3914414` | 980 |

Only the first two complete bodies are compared. Mapper cleanup slices are
context, not a complete mapper CFG. `observations.tsv` retains original bytes,
trimmed Capstone disassembly and direct call sites `0x39143e9`/`0x3914407`.
`report.json` records all direct branch edges in the destructor bodies.

Each helper loads the outer pointer at +8 and initialized row count at +16.
It visits exactly that many 104-byte rows, testing inner capacity at row +24,
loading its pointer at +32, and releasing `capacity * 72` bytes with flags zero.
Inner length, summary presence, payment and largest payload are irrelevant to
destruction. Zero-capacity inner storage is skipped, including its dangling
pointer; an empty vector with reserved capacity is released. After all initialized
rows, nonzero outer capacity releases `capacity * 104` bytes. Spare outer slots
are not visited. The second helper has identical structure and allocator binding.

At the mapper's reserve-failure cleanup, the pending user's record allocation
is released before dropping accumulated rows through `0x36da130`. The other
cleanup path passes the saved collector to `0x38f4f10`. Both then resume unwinding;
this packet validates the selected static call edges, not the unwinder itself.

## Rust recovery and comparison

`recovery.rs` owns `Vec<Record>` inside a `repr(C)` 104-byte account result.
`Record` is 72 bytes. Ordinary compiler-generated `drop_in_place` provides the
complete destructor; there is no assembly, byte transplantation or generated
source from target bytes. The supplied raw pointer must designate a valid,
uniquely owned Vec and must not be used or dropped afterward. Tests enforce this
with `ManuallyDrop`. This is a destructor recovery, not a general native-memory
parser or an integration into the pinned settlement crate.

The explicit allocator adapter lowers deallocation to the observed three-argument
release ABI. Its allocation side uses System **only for owned offline fixtures**;
no target allocation/growth identity is claimed. Test `funding_release` records
pointer, byte count, flags and order, then calls host libc free. It never calls
target code. This fixture allocator is Linux-specific and not production wiring.

Two sequential Rust 1.95.0 builds (`--edition=2021 -O --crate-type=lib --emit=obj`)
produce the same unmodified 128-byte `.text.funding_drop` body. `compiler.hex`
retains its bytes; `report.json` retains its hash and raw difference positions.
Both target bodies match all **120/120 nonrelocation bytes**. Raw equality is
false: eight operand bytes differ per function. No body truncation or padding.

The only masks are object relocations at offsets 32..36 and 114..118,
`R_X86_64_GOTPCREL funding_release - 4`. Both target operands independently
resolve to GOT slot `0x64df4a0`; its actual `R_X86_64_RELATIVE` relocation has
addend `0x635de30`. Replay retains the unresolved on-disk slot bytes separately.
No dynamic relocation is inside either target body. There are no other external
calls, vtables or data bindings in these bodies. The inner register call and
outer tail call share that allocator binding; allocator internals remain open.

## Replay and controls

From repository root, without arguments or network:

```sh
python3 research/work-items/RE-010-i3919-exchange-rebuild-collector-drop/replay.py
rustfmt --edition 2021 --check research/work-items/RE-010-i3919-exchange-rebuild-collector-drop/{recovery,check}.rs
make doctor verify > work/round7-20-final-doctor-verify.log 2>&1
```

Replay writes only ignored `work/`, compares retained artifacts, and executes
only independently compiled Rust. Tool versions are in `tools.txt`.
At optimization levels 0 and 3, 126 allocation-shape cases plus two ownership-move
checks validate pointer preservation, release order, capacities versus lengths,
zero capacity, reserved empty vectors, spare outer slots, and summary tags 0/1/2.
Tag 2 is a destructor-independence control, not a valid settlement output claim.

240 one-byte corruptions outside relocation operands, four extent corruptions,
and two allocator-slot corruptions are rejected. The slot controls deliberately
pass masked body comparison before failing binding validation. Three independently
compiled source mutations change record stride, record-vector offset or release
flags; all fail the comparison. These checks bypass target whole-file digest
validation for mutation testing; the original artifact is authenticated first.
`offline.log` retains passing results. Full suite/catalogue remain coordinator-owned.

The first replay mistakenly expected a resolved allocator pointer in the on-disk
GOT bytes. It failed and was corrected to use the ELF relocation addend; no failure
was bypassed. No captured instruction execution or emulation was used.

## Remaining gaps

This closes two bounded destructor comparisons, not settlement, collection or
allocator identity. Nominal original types, successful owning transfers, allocator
implementation, allocation failures and unwind execution remain outside the claim.
The ordinary owned Vec layout is compiler-version-specific. No gates requested.
Next recover the complete serial mapper with its exclusion-tree and reserve/error
paths, retaining this destructor as a validated cleanup dependency.
