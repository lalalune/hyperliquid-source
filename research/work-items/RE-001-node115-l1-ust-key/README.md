# RE-001 #3929 · Ten UserState fields reached through Exchange.Locus.ust

Static Linux x86-64 node #115 at artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Input inventory [size readers](../RE-001-node115-l1-size-readers/),
snapshot 3cacac2966956ef550cb286e82f4965cff4adae5 plus that packet.
All addresses are ELF VAs and ends are exclusive.

## Evidence

What does the fifth caller of the signed JSON integer reader at 0x3fbc6a0
decode? The other four are the three Ntli sequence visitors at 0x41fca90,
0x41fcce0 and 0x41fcda0 and the Szi reader at 0x4217720. Walking back
from the remaining caller at 0x40630d0 exposes a UserState decoder and
a field parser outside the earlier forward inventory.

* The Exchange reader at 0x40908e0 calls Locus at 0x4112920. The duplicate
  test at 0x4112d25 jumps to 0x411523f, which loads the three bytes
  `ust` at 0x7c3759. Its colon path from 0x4112d59 reaches 0x41132a3,
  then 0x41132c0 calls 0x3fc3510. The list path repeats it at 0x4114e19.
* Follow the single-parent chain through 0x470ab70 and 0x3f726a0
  to [0x40630d0,0x406416a). This explains the type behind the 96-byte
  entry stand-in in [the vendor study](../RE-002-node115-vendored-p16-alt-instances/).
  It agrees with the [Locus model](../RE-008-fam-a-order-decoders/state/l/src/locus.rs).
  The vtable at 0x6480980 selects 0x42294e0, which references
  `struct UserState` at 0x456830. The reader calls the exchange
  UserAbstraction reader at 0x4063949.
* At 0x4063380 the caller passes an output address and the parsed
  string pointer and length to [0x41fe460,0x41fe4fb). It checks byte
  zero against 1, then indexes 0x7c071c using byte one. For each of
  the first ten destinations, [offline.log](offline.log) gives the
  guard, duplicate handler and independently referenced key bytes.
  In order they are ln, R, C, P, t, no, f, r, a, s. Unknown keys
  return 10. The field function has no mapped panic Location, external
  call or observed address slot.
* The other chain in [windows.json](windows.json) locates the earlier
  [anonymous discriminator](../RE-001-i11363-w14n45-short-field-table/)
  below the other Exchange and Locus readers. Its tag 9, 162-byte
  extent and narrowed second length check differ. It receives no
  additional credit here.

## Implementation and comparison

[field.rs](field.rs) uses a Rust str match with a field enum and a
boxed error as a layout stand-in. Only the success arm occurs here.
The target's exact generic error type is unknown. An initial single
optimization pass gave 157 bytes. Two independent rustc 1.95.0 ThinLTO
builds give the same 155-byte STT_FUNC and 50-entry table. Of 155
bytes, 151 agree raw and all 151 outside the sole PC32 at +52 agree.
The compiler emits 50 more PC32 relocations into the function. Placing
all 51 with S + A - P at the observed function and table (0x7c72f0)
reproduces 355/355 bytes. The CIE and placed FDE also agree. No LSDA.
All single low-bit flips in the placed code and table and both length
controls fail. This uses target placement and does not predict link order.
Only the unlinked function is offered for registration.

[retain.sh](retain.sh) makes the signed primitive reader address-taken
in a scratch copy of the previous size probe. Its signed outer reader
now has 1,754 bytes versus 1,727. Both outer models reference their
primitive reader at object offset 443. The primitive readers at
0x3fbc6a0 and 0x3ef2dc0 match 338/385 and 342/389 raw respectively,
and entirely outside twelve four-byte compiler fields each.
Their field order agrees. Nine destinations transfer between them.
The other three are two Expected tables per type, selecting the
25-byte formatters 0x38db820 and 0x38db960 and strings i64 and u64
at 0x945186 and 0x94518c. Swapping all twelve destinations fails.
Restoring just the three table references gives exact placed bytes.
These helpers were already registered.

## Inventory and limits

The proposed owner is exchange based on the Locus key and the
UserAbstraction call. The bare UserState formatter is shared and
allocated to risk. A source file path for this specialization is
unproven. Count the field leaf once and the 4,250-byte reader once
as open. Applied to the fixed snapshot, this proposes exchange
883 members, 874 compared including two failures, nine open.
The eight-scope union becomes 9,459 with 9,369 compared including
66 failures and 90 open. Keep generic wrappers and the other codec
chain outside this delta. No gate change. The next question is how
the ten values, defaults and duplicate errors map to the ust row.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e), LLVM 22.1.2. From the repository root with
unused directories. No captured binary or linked probe is run.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-ust-key
make fde-index
bash "$p/compile.sh" work/ust-fields
bash "$p/retain.sh" work/seed80a
bash "$p/retain.sh" work/seed80b
python3 "$p/trace.py" work/ust-fields work/seed80a work/seed80b >work/ust.log
cmp "$p/offline.log" work/ust.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```

To register from verified objects, append `--register` to the trace.py
command and run `make catalogue`.
