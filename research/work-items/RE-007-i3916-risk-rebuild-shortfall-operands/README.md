# RE-007 #3916: bind margin-mode shortfall operands

Component `risk`; Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `28db14324bba70fec04fd2692ad2adbec7958044`.
New MIT evidence and tests; no production source, prior evidence, registry or gate changes.

## Question and overlap

Close the **unplaced operands** in the existing complete Rust recovery of
`UserState::initial_shortfall`, ELF VA `0x3bebd70..0x3bec0f2`.
The original packet `RE-007-i3916-risk-initial-shortfall` established all
830 non-relocation bytes, but left 17 RELA fields zero. This increment reuses
that independently authored source and adds disjoint binding proof for all
68 operand bytes. It does not claim a new function or new arithmetic recovery.
The exact pre-change window and empty seed record are in `inputs.json`;
no changing catalogue or whole shared crate is pinned. Earlier relation,
range, tier, writer and serializer work is excluded.

## Result

Two fresh Rust builds reproduce the original 898-byte compiler body.
All **898/898 bytes match raw after ordinary ELF relocation**, up from
830/898 unplaced. There are **zero masks**, 17/17 disjoint bindings,
225 decoded instructions, 34 internal branch edges, and **951 rejected
corruptions**. Both source and target complete FDE extents are checked.
`compiler.hex` is unplaced compiler output; `placed.hex` is derived solely
from that output using `S + A - P` (or the GOT-slot address for GOTPCREL).
No captured bytes are transplanted into compiler output. Undoing the
relocations exactly recovers the unplaced compiler body.

This is a body-level address-placement result, not an executable link,
helper closure, runtime differential test or whole-component identity.

## Observations and binding proof

All coordinates are original ELF VAs, mapped through PT_LOAD rather than
assuming one VA/file-offset delta. `comparison.json` records every source
relocation offset/type/addend, witness instruction bytes, witness FDE,
resolved address, GOT pointee FDE and Location contents.

The three disjoint witness FDEs are the available-margin query at `0x3beb700`,
the cross-position fold at `0x3beb980`, and the position summary at `0x448b800`.
Each is decoded from its FDE start to verify the witness boundary. Bindings
are frozen before the comparator reads the scored function body.

- The cross fold's call at `0x3bebb05` selects the position BTree iterator
  `0x37c5ba0`; source relocation symbols must identify the same iterator type.
- Available-margin and summary calls identify event slot `0x64e4ea8`,
  Result unwrap slot `0x64df6a0`, Option unwrap slot `0x64df830` and bounds
  slot `0x64df620`. Each actual RELATIVE relocation must lead to an FDE start.
- The ordinary accumulator addition uses `0x64765b8`, `qtys/mod.rs:834:1`.
  The subtraction uses `0x64765a0`, `impl_ntl.rs:70:1`.
  **The isolated-balance addition instead uses `0x648ba50`, also
  `impl_ntl.rs:70:1`.** Its disjoint witness is `0x448b949`. Identical path,
  line and column do not imply identical pointer identity or operation.
- Other Locations are the signed-requirement conversion at `qtys/mod.rs:847:1`,
  checked notional at `position.rs:204:57`, and oracle bounds at
  `clearinghouse/oracle/oracle.rs:433:18`. Exact string bytes, length, line,
  column and pointer relocation are checked. Source Location records are
  separately validated against the independently authored Rust line/column.
- The unwrap message is checked byte-for-byte. The Debug vtable's zero drop,
  zero size and alignment-one header are checked; its method pointer must
  identify an FDE. Method-body equivalence is **not** established.

The mode-dependent path treats mode 1 as isolated; other raw modes take the
cross arm in this function. Isolated value is saturated before comparing it
with the initial requirement, and equality skips the contribution. These
semantics were already recovered; the new tests stress their boundary behavior.
No maintenance-margin formula is newly claimed.

## Replay and checks

From repository root, no arguments required:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-shortfall-operands/replay.py
(cd research/work-items/RE-007-i3916-risk-rebuild-shortfall-operands && sha256sum -c MANIFEST.sha256)
```

Linux x86-64; Rust 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
GNU binutils 2.42. Cargo runs offline/locked, with at most two jobs and empty
build-specific Cargo homes. The existing crate specifies ThinLTO, opt-level 3,
overflow checks, 256 codegen units (rows: 4). Replay adds symbol-mangling v0,
save-temps, and `-Clinker=true` to retain post-ThinLTO compiler objects without
claiming an executable. Only the separate Rust reconstruction tests run.

Five test groups include 5,040 mode/leverage/sign/balance matrix cases,
strict isolated threshold equality, i64::MIN unsigned magnitude, wide division,
saturation event ordering, invalid price/product/requirement and oracle-bound
panics, empty balances, and a physically wrapped deque. An i128 reference
clamps each arithmetic step separately. This is static-backed reconstruction
validation, not captured-runtime equivalence. Controls independently reject
all 17 shifted bindings, all 17 wrong relocation types, all 17 wrong source
roles, every one-bit body corruption (898), and both extent changes.

See `validation.txt` for exact repository checks and two isolated replay paths.
No baseline failure was bypassed: an initially incorrect source-path inference
for the isolated-add Location and a shortened oracle path were rejected and
corrected to the observed bytes. No networking or captured execution occurred.

## Remaining gaps

The event body is an explicit test stand-in counting saturation events; it
does not reconstruct the target logging backend. Placement of its call operand
does not validate that helper. Iterator internals, panic implementations,
Debug method equivalence, original data layout beyond checked records,
unwind semantics beyond FDE extent, original source Location identity and
whole-ELF linking remain open. Safe tests require nonzero leverage; native
zero-divisor behavior is not established. No new denominator or gate is requested.
Next independently compare the referenced Debug method and iterator body,
without attributing their correctness to this caller comparison.
