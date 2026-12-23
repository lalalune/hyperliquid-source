# RE-009 #3910 · ArchiveIndex block number by hash

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base b659f4b9ef. Addresses are ELF virtual addresses. Static only.

## Evidence

At 0x2a23cc0 the direct call e85b4ec7ff reaches 0x2698b20. The
[archive index scan](../RE-009-node115-archive-index/) identifies six
number calls and their 40-byte receiver adjustment. FDE 0x112bad8 gives
[0x2698b20,0x2698f31). The hash key, depth 32, missing pin, numeric decode,
formatted error and both pin cleanup paths fit the same generic Rust read
as the [transaction lookup](../RE-009-i3910-archive-tx-placement/).

The earlier build gave 1,062 bytes. Its diagnostic String niche check
survived after pin release. An explicit two-case result with a separate
storage error return gave 1,037 bytes and split the common deallocation.
Following the [point reader](../RE-009-node115-point-reader-shape/), the
probe moves the database read inside a fallible helper. It carries database
and format errors in separate String variants until the outer Option
conversion. The CPU now clears ebx at 0x2698ce0 on the storage error path
and at 0x2698e78 on the format error path. Both use 0x2698e80 to release a
nonempty allocation. At 0x2698d68 the successful decoder checks tag 9,
takes the word at +8 and destroys the pin before returning Some.

This is a sufficient code generation model. The first three variants model
drop layout only. A boxed String witnesses one owned pointer in the unused
third variant. A boxed dynamic error there gave 1,091 bytes in exploration.
Neither its original type nor the enum names are known. The patch is applied
only to a scratch copy of the Rust crate.

## Comparison

One new STT_FUNC and target FDE, 902/1,041 raw before placement, 897/897
outside 36 four-byte RELA fields, 1,041/1,041 after placement with no mask.
[census.json](census.json) records object bytes, differences, all offsets,
types, addends, symbols and destinations. [bodies.bin](bodies.bin) contains
the result of S + A − P. No instruction bytes come from the target.

* 34 references share a symbol, kind and addend with the same build's
  950-byte transaction lookup. The check reproduces the peer object and
  replays its placement from registered callees, ELF slots and sibling
  format data. Repeated references to one symbol use its last peer field.
* The +0x244 any_num symbol occurs four times in the compiled transaction
  visitor. Its four target fields agree on GOT 0x64e2580, a RELATIVE to
  registered rmp-serde helper 0x348e980. The symbol suffix alone cannot
  distinguish all monomorphizations.
* The +0x1fb EOF reference cannot be resolved by text alone. Eleven copies
  of the message occur. Seven references to the same object symbol in the
  visitor independently select 0x641ccb0. Its RELATIVE points to 0x5c8728.
  The probe follows the R_X86_64_64 in the defining CGU and checks the
  27-byte message, length and kind 37. Neither binding uses the number
  lookup's target displacement.

### Numeric reader and dispatch data

Following the actual symbol at +0x244 into the archive build reproduces the
798-byte dependency at 0x348e980..0x348ec9e. FDE 0xdd609c has no LSDA.
758 bytes agree before placement and all 754 outside its 11 fields agree.
The range check at 0x348e989..0x348e995 selects 33 indices from 0xc0
through 0xe0. The target LEA at 0x348e995 locates the table at 0x78f3d0.
Using this base, each compiler PC32 addend predicts a branch destination
of 0x348e980 + addend − field offset. All 132 bytes agree. Shifting the
table by one entry fails. This conditional table comparison leaves its
absolute placement open.

The helper's +0x243 field names the very same compiler EOF symbol yet
the target uses 0x64622f0. Its text and record agree in content with
0x641ccb0. Choosing that helper's address for the caller would be wrong.
This limits the binding inference to the visitor and lookup pair.
No additional registration for the reader or the data.

Both clean builds preserve the transaction and the 5,436-byte visitor
comparison. They receive no additional credit. The number FDE matches
outside [4,12) and [17,21), its CIE offset, initial PC and LSDA pointer.
The two raw FDEs in [offline.log](offline.log) differ in the CIE offset.
The check resolves both to the transaction probe's CIE and zeroes only
[4,8) in the stored object record. Target CIE 0x103d604 is checked through
the peer. All 80 LSDA bytes at 0x22caa0 agree. Build-dependent symbol
hashes and the anonymous EOF label are normalized after cross-object joins.

## Source repin (2026-12-23)

[archive-index-u64-read](../RE-009-i3910-archive-index-u64-read/) (1a62119b61) later added
`lookup_u64` and `read_u64` to `src/node115-db/archive-block/index.rs` and routed
`block_number` through `read_u64`. Against that file the old patch failed (hunk 2), and the
generic `read<u64>` instance this packet compares was no longer emitted.
[lookup.patch](lookup.patch) now applies to the current file and routes `block_number` back to
`read`. The other changes are the same, and the unused `read_u64` stays in place.
[repin.log](repin.log) records the rebuild: its census lines equal the second run in
offline.log (1041/1041, 897 outside relocations, LSDA 80/80, transaction 950/950), and
`--write` reproduces census.json and bodies.bin byte for byte.

## Reproduce

From repository root on Linux x86-64, Python 3.12, pyelftools 0.33,
rustc 1.95.0 (59807616e), locked archive-index-read dependencies cached.
[build.sh](build.sh) uses the visitor probe's sequence consumer, release
ThinLTO, checked overflow, saved objects and four jobs. Empty native
archives and unresolved native symbols are inherited from the probe.
No output executable or captured program runs.

```sh
d=research/work-items/RE-009-i3910-archive-number
for i in a b; do
  bash "$d/build.sh" "$i"
  python3 -B "$d/census.py" "work/number-$i/run/objects"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on tree a to regenerate and --register on b followed by
`make catalogue` to register only the number lookup in fp-storage.
The checker rejects every one-byte displacement change, a bit flip at
each byte, shifted boundaries, truncation and shifted LSDA. Native RocksDB
linkage, complete helper identity, whole-component ownership, error variant
provenance and runtime behavior remain open. No gate change. Next compare
the async reader at 0x2b2be60 with the same diagnostic ownership model.
