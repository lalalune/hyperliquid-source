# RE-009 #3910 · Static Bytes clones and the tables they return

**All 46 remaining registered copies of the static clone match their
entire 30-byte functions.** The change is 1,230 to 1,380 matching bytes.
Each prior copy had one four-byte field at +22. The [previous registrations](previous.json)
keep the earlier source, field and digest. The 31 Foundation and 15 EVM
entries retain their IDs and vendored-crate ownership. These are possible
callees from [Storage's conditional receiver analysis](../RE-009-i3910-bytes-vtables/),
with no new first-party Storage credit or change to the receiver set.

Only the Linux x86-64 node #115 file was inspected. Its SHA-256 is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Neither the captured executable nor a linked probe was run. The
[comparison](comparison.json) covers the complete group for controls.

| Test population | Code | Frames | Search records | Dynamic pointers |
| --- | ---: | ---: | ---: | ---: |
| 55 groups of drop, clone and is_unique | 1,870/1,870 | 3,300/3,300 | 1,320/1,320 | 275/275 |
| Of these, clones with prior fields | 1,380/1,380 | 920/920 | 368/368 | 46 clone references |

The rows overlap. Nine clones already had a full placement. All the
leaf unwind records already have owners. The tables have only RELATIVE
fields and no comparable non-relocation bytes. No new data registration
is proposed for any of these objects.

## Which inputs determine the address

The [receiver census](../RE-009-i3910-bytes-vtables/) and earlier
[empty-buffer placement](../RE-009-i3910-twins40/) exposed the pairing
before this experiment. This is a replay of an observed layout rule. The
[prediction](prediction.json) can be regenerated without the earlier copy
labels, prior candidate list, measured displacements or table back-pointers.
The [placement code](plan.py) consumes the following inputs.

* [The Rust object](compiler.json) supplies all three unlinked functions,
  their CIE and CFI, a PC32 at +22 with addend −4 and the five ordered
  absolute method relocations. The cloned result stores its own table at
  +0, the unchanged pointer at +8, length at +16 and zero at +24. The
  PC32 destination is the table, giving the signed word `table − clone − 26`.
* The indexed extents contain exactly 55 triples with length 1 at −16,
  30 at the center and 3 at +32. These facts identify the code candidates.
  The primary defining crate is separate and has different spacing.
* In the [linked bytes crate](../RE-002-node115-bytes-block-link/), the
  conversion methods occupy `0x161be20` and `0x161bd80`. There are 56 pairs
  of consecutive RELATIVE addends with those values. Removing the primary
  table at `0x6403fc0` leaves 55 addresses. Thus **110 of 275 method slots
  are inputs** to this reconstruction. The other 165 are predicted.
* Pairing the sorted sets assumes the same order of code and tables in
  this group. The whole table at each address, the three private methods
  and the field in the clone are compared only after pairing. A separate
  check drops the order assumption and instead finds the single RELATIVE
  reference to each clone. This inverse lookup agrees in 55 of 55 cases.
  This check consumes the clone slot, so its role is corroboration.
* Each triple sits between two exterior records sharing the primary CIE.
  Their addresses and the first one's length leave exactly 60 bytes.
  The compiler tail already includes the augmentation length. The solver
  places three 20-byte records into this gap and derives their eight-byte
  search entries using the global start ranks. FDE extents are inputs to
  this test. The test adds no independent function-boundary claim.

[Two erased images](exterior.py) replace every selected leaf, frame,
search record, the 55 method arrays and their 165 private method addends
with either 0x55 or 0xcc. The predicted bytes are identical. With the
110 conversion addends erased too, the now supplied table set has
[357 exterior LEAs in 244 FDEs and four exterior RELATIVE references](exterior.tsv).
Every matched instruction is decoded from the containing entry. The one
table without a LEA, `0x63f7a20`, has an exterior pointer at `0x63f7a48`.
Address references alone do not establish a particular dynamic receiver.

## Compiler evidence and limits

The [Linux build](linux.log) and [cross-build](local.log) produce the same
relocatable object. The standalone compiler reproduces the three leaves.
Its two conversions are 136 and 164 bytes against 120 and 153 in the
linked crate. This negative result is retained. The earlier linked
conversion methods are explicit inputs, and a single equivalent link of
the caller graph remains unproved. Order is a property checked here for
this specific group and cannot be transferred to other compiler copies
without testing.

From the repository root, use Python 3.12, Capstone 5.0.7 and
pyelftools 0.33. The optional rebuild needs Rust 1.95.0, the Linux x86-64
target and ar. Choose a fresh output directory.

```sh
p=research/work-items/RE-009-i3910-static41
bash "$p/replay.sh"
bash "$p/replay.sh" --rebuild work/storage-static-bytes
python3 -B "$p/verify.py" --propose work/storage-static-bytes/proposal.json
```

The [local](offline.log) and [Boat](boat.log) proposal digests agree.
The controls reject all 3,025 other table assignments, 275 moved method
pointers and 1,760 single-bit changes to the predicted fields. One bit
per byte was also flipped independently across all code, frame and search
bytes. The first local frame encoder double-counted the augmentation
length and failed the 16-byte payload check before producing a plan.
The corrected [plan](prediction.log) predates the [recorded comparison](first.log).
