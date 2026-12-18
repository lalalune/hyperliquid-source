# RE-010 #3925 | Subaccount creation at 0x366a620

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7b29fb7fd7. Can one Rust body account for admission,
error propagation, two index updates, the owned return and cleanup?

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33. Use empty output
directories and an offline Cargo cache for the locked address probe.
Only static inspection and independently built tests run. No captured
binary or probe executable runs.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-create-row
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/v75/b2 work/v75/b3
python3 "$p/check.py" work/v75/b2 work/v75/b3 >work/v75/create.log
cmp "$p/offline.log" work/v75/create.log
bash "$p/control.sh" work/v75/b4 >work/v75/negative.log
cmp "$p/control.log" work/v75/negative.log
python3 research/work-items/RE-001-i3925-subaccount-create-ownership/verify.py
```

The harness reuses the [address probe](../RE-010-i3925-vaults-address-abi/)
and the length check from [rename cleanup](../RE-001-i3925-vaults-subaccount-modify-cleanup/).
The error layout reserves unknown tags and adds the observed 20-byte
payload of error 231. Real IndexMap 2.10.0, hashbrown 0.15.4, chrono
0.4.38, ethers-core 2.0.14 and tiny-keccak 2.0.2 supply the operations.
The release profile uses checked overflow, opt-level 3, ThinLTO, two
codegen units and 16 for ethabi and the harness. The local map wrappers,
label type, LazyLock and build partition are probe choices. They do not
establish the original crate graph or exact source spelling.

## Evidence

All intervals use ELF VAs and exclusive ends. The indirect call at
0x285cbb8 goes through 0x64e6a48 to the .text FDE
0x366a620..0x366ac91. The prior [creation and label replay](../RE-001-i3925-subaccount-create-ownership/)
provides the call graph, panic Location, 160 admission cases including
43 appends, exception transfers and corruption checks. Its existing
Rust fixture tests also passed twice. Those fixtures exercise the
separate behavioral implementation.

* Below 10,000,000 raw units, 0x366a643 converts the volume and
  divides by 100. The count limit is 10 plus the smaller of 70 and
  the integer quotient by 10,000,000,000. Equality rejects the row.
* After address derivation, a lazy state read precedes reverse lookup.
  At 0x366a79e the collision path copies the child into the error.
  The 100-byte length limit precedes the validator at 0x366a988.
  The validator separately enforces 1 through 16 bytes and lowercased
  uniqueness. The compiler emits the observed success tag 0x1a2.
* At 0x366aa79 the reverse insertion precedes the forward entry and
  default at 0x366aa94 and 0x366aa9e. The clone at 0x366aab3 feeds
  the 64-byte vector append. Its addresses start at offsets 24 and
  44. The caller receives the original label and addresses at +8.
  The 45-byte LSDA agrees including the growth landing pad that
  releases the clone before the original.

## Implementation and comparison

Two independent target directories produce identical ELFs, object
sections, relocation records and frame extents. The complete 1,649-byte
STT_FUNC has 1,553 equal unplaced bytes and 1,549 of 1,549 outside
25 four-byte PC32, PLT32 and GOTPCREL fields. Its masked extent has
one hit. With the entire target body zeroed, place each field as
destination plus compiler addend minus field VA. The addend is -4
except +20 for two state references at offset 24 within the LazyLock.
All 1,649 bytes agree after placement. CIE personality, FDE backlink,
initial PC and LSDA field are relocated. The CIE, FDE and LSDA then
agree in full. See records.json, object.bin, placed.bin and offline.log.

Direct roles use the earlier call graph. Indirect roles use resolved
implementations and RELATIVE slots. Fifteen growth slots share one
implementation. References at 0x2678cdd, 0x38a28fd and 0x58c8530
select 0x64e6088. The alternate slot 0x64e5f90 fails. The scale uses
the division at 0x44d941a. The lazy state uses 0x44aa372. The table
and once Location use 0x1500b48 and 0x1500b4f. The assertion has one
rodata hit and the matching l1/src/sub_account.rs Location is line
75, column 13. These choices were informed by prior observations,
so this is a placement consistency check. No code bytes are imported.

Returning an explicit local row from make_row reproduced the contiguous
40-byte address copies. Removing forced inlining of User::hash changes
the two lookup arguments and produces a 1,648-byte function. The
checker rejects a shifted start, truncation and each displaced binding.
A one-bit mutation at every byte passes the mask only in a relocation
field and always fails full comparison.

## Results and limitations

One new vaults window only. Use check.py --write with the two build
directories to regenerate the records and --register to apply through
the vaults registry writer. The seven equal-size helpers with zero
differences outside their own fields are get, probe, validate, rows,
derive, once and panic. The label clone has 75 differences outside
three fields despite equal length. Hash, insertion, entry, deallocation
and growth differ in extent. The control initializer models the lazy
state layout only. Its target callback at 0x1568de0 and vtable methods
0x1568980 and 0x155fd80 are unresolved in this build. The once and
assertion source locations differ in the harness. No helper, data,
dynamic import or gate credit. Next resolve the clone at 0x141e750
and the growth specialization at 0x43bbb80 in the same build.
