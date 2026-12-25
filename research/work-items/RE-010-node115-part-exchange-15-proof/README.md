# RE-010 #3919 exchange worker 15 — validator entry placement and unwind

Tested base 7f21f18d2f99514a8d8d5c84635931ecb883bada, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All addresses are ELF VAs. This packet adds a verifier and compact offline
logs for the existing node115-exchange-validator-action-2c77640 row. No
registry, source or gate changes. Coordinator candidate for stronger placement
and unwind evidence on this row, zero extra implementation bytes.

## Question and inputs

Can the ten fields in 0x2c77640..0x2c77ba5 be predicted without using the
entry's operand values, and does its compiler unwind record agree?
The catalogue records 1344/1381 raw equal, 1341/1341 outside 40 relocation
bytes. There was no corresponding seed hit. The index identifies FDE 38138.
The earlier RE-010-node115-validator-entry-twin-check establishes the two
families and separate Location records. RE-008-node115-staking-identity-batch-8
provides the independent probe.rs, helper contracts and baseline bodies.bin.
We rebuild that complete Rust unit with its original ThinLTO recipe. The
temporary cdylib allows unresolved symbols and is never loaded.

The assigned no_std package has no external dependencies. lib.rs stops at
first calls or returns, input_only_driver.rs is a std fixture adapter and
compare_step.rs is a separate signed-result projection. Its standalone test
covers sign extremes and exhausted siblings. Cargo integration tests exercise
the prefix including amount and depth boundaries. These units do not implement
the full function. The comparison below applies to the registered Rust probe.

## Observations and placement assumptions

* The two incoming calls and the peer calls are decoded in their actual
  unwind extents. In 0x2bf00f0 only one direct call each reaches a 671-byte
  and an 842-byte FDE. Assign clone and drop using the prior helper identities.
  Across the unwind table only one 285-byte body calls this drop followed
  by a slot bound to 0x3c34fd0. This identifies the delegate wrapper.
* The four staking helper VAs from batch 8 each have a unique RELATIVE slot.
  The memcmp GLOB_DAT is unique. These are binding assumptions about the
  helper roles, independent of the ten caller displacements.
* Exactly two .data.rel.ro records describe impl_user.rs 195:40 with the full
  exchange path. Assuming distinct records per twin as observed previously,
  exclude the one referenced by 0x560fa10. The alternative fails the comparison.
  This predicts the address only. The local probe emits probe.rs 136:59
  (8-byte name versus 28), so the data itself remains unequal.
* offline.log contains the complete unlinked text, disassembly of each field,
  original difference offsets and actual ELF relocation symbols. Types 2, 4
  and 9 are PC32, PLT32 and GOTPCREL. Compare each signed little-endian
  destination or slot plus addend minus field VA separately. All ten agree,
  including the three already equal bytes. All other bytes compare directly.
  No patched code or output ELF. Capstone decodes 268 instructions and all
  39 jump targets are internal instruction starts.
* Decode .eh_frame_hdr independently and verify actual FDE start and extent.
  The object PC32 relocation selects the function's FDE. The header's frame
  base selects the identical 24-byte CIE also used by the previous FDE.
  Predict the CIE backward distance and function PC-relative field from
  these coordinates. Seven raw bytes differ in those two fields. All 76
  bytes agree with placement, including the entire unmodified CFI program.
* Flip bit zero independently at every observed code and FDE byte after
  digest validation. All 1457 corrupted inputs fail the field or direct
  comparison. A first exploratory scan ran past a load boundary before
  restricting Location reads to complete .data.rel.ro records. Initial
  substring matching also confused delegate with undelegated_balance.
  External symbols now use exact names.

This is conditional placement evidence. The target layout, helper identities
and distinct twin records are inputs. It does not recover original linker
layout from source, prove runtime behavior, close the lifecycle callee or
establish full ELF identity. A next check is the 8082-byte apply_action
callee and its outgoing calls.

## Replay from repository root

Use the installed Linux tools recorded in offline.log. The verifier prints
the precise rustc flags. checks.log retains the selected test names and
baseline verification summary. Full integration suite remains with reviewer.

```sh
mkdir -p work
make doctor >work/doctor15 2>&1
make verify >work/verify15 2>&1
CARGO_TARGET_DIR=$PWD/work/target15 cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-user-admission-prefix/Cargo.toml
rustc +1.95.0 --edition=2021 --test src/node115-user-admission-prefix/compare_step.rs -o work/compare15
work/compare15
p=research/work-items/RE-010-node115-part-exchange-15-proof
python3 "$p/verify.py" >work/replay15
cmp work/replay15 "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
