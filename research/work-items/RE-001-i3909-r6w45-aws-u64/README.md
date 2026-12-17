# RE-001 / #3909 / #3929: missing AwsName integer reader

Component: `constants`. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `9228a69fa` (fresh origin/main). Static analysis only: neither captured
ELF nor compiled probe is executed. New code is MIT.

## Finding

The existing reconstructed `global-constants::AwsName` serde derive, instantiated
through vendored rmp-serde 1.3.0 / rmp 0.8.14, emits the missing integer reader.
Its complete 637-byte body matches node FDE `[0x14c1cb0, 0x14c1f2d)` outside
seven genuine linker-emitted four-byte relocation fields. 609/609 non-relocation
bytes agree; 610/637 bytes agree without normalization. The probe's compiler
output is retained unchanged in `probe.bin`; no target bytes are transplanted.

The 79-entry jump table at target VA `0x4643d0` has identical function-relative
arm destinations. Each arm stores `(index << 8) | 9` and returns; the opening
unsigned comparison admits exactly 0 through 78. The body comparison includes
that bound, branch direction, result stores and error-path instructions.
This is a static comparison, not a new behavioral execution claim.

The seven relocated operands are resolved separately:

| Field offset | Target VA | Evidence |
| ---: | --- | --- |
| 16 | `0x4643d0` | All 79 jump-table destinations and stores agree |
| 521 | `0x63f8ca8` | RELATIVE pointer to `0x464893`; exact 25-byte error text and descriptor length |
| 533 | `0x63f8c88` | Vtable null drop, size 16, align 8; fmt body compared |
| 555 | `0x64dfed0` | GOT resolves to `Unexpected::fmt`; complete 705-byte helper compared |
| 577 | `0x15ebb90` | Complete 16-byte Display forwarding helper compared |
| 589 | `0x446a6b` | 29 bytes of format pieces agree |
| 607 | `0x14a9620` | Complete 154-byte Error::custom helper compared |

The vtable fmt helper is 23 bytes. All four helper bodies agree outside their
own linker-emitted relocation fields. Their destinations and comparison records
are in `measurements.json`; recursively establishing their complete helper/data
closure is **not** claimed.

## Text-anchor census and denominator

Searching `.rodata` finds one exact `variant index 0 <= i < 79` string, then
`.rela.dyn` identifies one pointer/length descriptor. A whole-`.text` scan for
RIP-relative LEA encodings with REX 48/4c, confirmed by disassembling the owning
FDE from its start, finds exactly one reference: `0x14c1eb6` in this function.
This catches the omission from the existing Location/name-table census.
It is not a proof against arbitrary pointer propagation, other addressing
forms, or inlined functions without these anchors.

The live registry has no window starting at this address. `candidate-window.json`
is an unapplied registry proposal for the coordinator; this packet changes no
registry, denominator test, progress record, generated catalogue or gate.
Adding this window to the prior denominator would yield 48 first-party windows
(43 raw-equal, 5 normalized-only), 37,009 bytes; including its 27 dependency
windows would yield 75 windows and 47,158 bytes. Those are proposed arithmetic,
not an accepted full-scope coverage claim. The prior denominator's other 74
windows were not freshly rebuilt here.

## Reproduce

From repository root:

```sh
python3 -B research/work-items/RE-001-i3909-r6w45-aws-u64/replay.py
```

Default replay deletes only `work/w45-r6/build-vendored`, builds the packet
probe afresh with `cargo +1.95.0 build --release --offline --locked`, and writes
measurements under `work/w45-r6/`. `--existing` skips compilation. Build uses
at most two jobs, ThinLTO, opt-level 3, overflow checks and `--emit-relocs`.
All dependencies are repository-vendored path patches; the lock has no registry
sources. Exact tool versions, source hashes, masks and commands are recorded.

The first attempt to build the older `RE-015-node115-aws-name-visit-enum`
harness failed because its registry byteorder 1.5.1 was absent offline.
`initial-build-failure.log` preserves that result. The new packet-local probe
uses that repository-vendored version and the actual `src/global-constants`
crate; no prior harness or shared source was edited.

Controls: all 609 single-byte mutations outside the relocation fields fail the
body comparator; all 79 single-entry jump-table substitutions fail the table
comparison. Full raw disassembly is in `target.disassembly.txt`.

## Limits and next step

This identifies and reproduces one omitted constants function. FDE bounds are
verified, but CIE/FDE/LSDA equivalence for the new window is not compared. No
whole-node equivalence, full constants gate revalidation, or recursive helper
closure follows. The next coordinator action is to independently replay and
review `candidate-window.json`, integrate the text-anchor check into the shared
audit, and reconcile denominator/test/progress/catalogue together. Gate policy
remains the owner's decision.

## Checks

`make doctor`, `make verify`, `make reproduce`, and the default fresh-build
replay passed. Doctor reports analysis ready and whole-node exact rebuild not
ready. `checks.json` records the base and final fetched main revisions and any
relevant path drift. Baseline/final full suites and catalogue integration remain
with the coordinator.
