# RE-007 #3916 · OracleSnapshot JSON at 0x1f41c00 and its history at 0x1e2aa20

Risk, Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b41ede7bfd. Which JSON reader consumes the snapshot and
what does it require of the price vector?

## Evidence

The reviewed [type table](../RE-001-node115-function-owners/type-owners.tsv)
assigns OracleSnapshot to risk. This comparison covers two serde_json
dependency specializations. The complete .text FDE spans ELF VA
[0x1f41c00, 0x1f42351), file [0x1f40c00, 0x1f41351).
The parent [0x1e2aa20, 0x1e2b3b2) calls it at 0x1e2acd2.

- The map loop calls has_next_key at 0x1f41cde and parse_str through
  slot 0x64e08f8. At 0x1f41d3e and 0x1f41d46 it compares length four
  and little-endian 0x32737870, `pxs2`. Other keys reach ignore_value
  at 0x1f41dba. The missing and duplicate paths reference the same key
  at 0x459fb8 and different templates at 0x4325c4 and 0x43351a.
- The map and array reads at 0x1f41e4b and 0x1f41f2a both call
  0x1e36a00. Three free paths at 0x1f41fd0, 0x1f420a9 and 0x1f42334
  multiply by 32 then by three. This supports a required vector with
  96-byte elements. The array length error uses 0x6422208, which
  selects `struct OracleSnapshot with 1 element`. The other Expected
  vtable at 0x6426430 selects 0x2d4a5b0 and `struct OracleSnapshot`.

The parent spans file [0x1e29a20, 0x1e2a3b2). It is reached at
0x1d70a92 and 0x1d82abd from FDEs starting at 0x1d70a50 and
0x1d7f620. After sequence lookahead it calls 0x1e3e040 at 0x1e2ac88
then the snapshot at 0x1e2acd2. Error vtables at 0x6420618 and
0x6422cc0 select formatters for `a tuple of size 2` and `a sequence`.
The growth call at 0x1e2adb2 uses slot 0x64e2780, which resolves
to 0x455d100. The cleanup loops step by 40 bytes. These observations
and the comparison support a VecDeque of timestamp and snapshot pairs.

## Implementation and comparison

[lib.rs](lib.rs) follows the row hypothesis from the
[MessagePack pairs](../RE-008-alt-pair-contexts/) and uses the Time
model from the [JSON readers](../RE-002-node115-elf-json-struct-readers/).
The verifier adds the types and an append function in a
temporary library target of the same locked crate. [root.rs](root.rs)
takes the append and deque reader addresses in the binary. These are
build devices. With the types only in the binary, the 2,450-byte
candidate called grow directly with PLT32 at +915 (1,884 raw bytes
equal). The library build gives GOTPCREL at +916. The relocation at
+691 in this build names the exact snapshot symbol checked below.
The vector contains three price records per row. This outer comparison
alone cannot distinguish other row types with the same layout and
drop behavior. The timestamp parser, price invariants and aliases inside
the row remain assumptions.

Two clean Rust builds agree on both symbols, operands, selected
data, decoded CFI and exception tables. [records.json](records.json)
contains the comparison and the complete relocation list. Only the
compiler's four-byte fields with addend -4 are masked.

| FDE | Raw equal | Unmasked equal | PLT32 / PC32 / GOTPCREL | CFI rows | LSDA |
|---|---:|---:|---:|---:|---|
| [0x1f41c00](reader.bin) | 1676/1873 | 1669/1669 | 24 / 15 / 12 | 16 | 132 bytes at 0x1ddf28 |
| [0x1e2aa20](history.bin) | 2236/2450 | 2230/2230 | 25 / 10 / 20 | 16 | 148 bytes at 0x1d1050 |

Each target displacement is checked against its expected destination.
The verifier checks six GOT bindings, the _Unwind_Resume PLT import,
four vtables, literals and the length descriptor. It pins the extents
and hashes of 28 target helpers without counting them again. Both
decoded CFI tables and the two LSDA byte sequences agree.

The de.rs panic locations agree at 1750, 1838 and 1849, column 17.
The read.rs location differs at source line 597 versus target line
570, column 9. Paths also differ. No source line or code byte is
adjusted. Two relocation-qualified dependency windows, zero raw-equal
windows and zero unmatched selected windows. No first-party credit or
gate change. Whole-ELF placement, raw CFI encoding, time parsing and
independent equivalence of the other callees remain open.

The same-size SliceRead controls have 16 and 14 unmasked differences
respectively. This supports StrRead. The verifier also rejects 126
corruptions covering every destination, twelve unmasked bytes, extent,
missing relocation, addend and symbol. Next resolve the conversion
from the chrono representation into the state clock.

## Nested calls

[links.py](links.py) rechecks seven existing full FDE comparisons,
including the already linked vector and deque growth functions.
[links.log](links.log) records raw and unmasked counts and all nine
direct call sites. Each site rejects a changed destination.

- At 0x1e3e113 the timestamp reader calls the chrono NaiveDateTime
  visitor at 0x26f99a0. See the [clock trace](../RE-004-node115-nonce-key-decode/removal-clock/).
- The vector reader at 0x1e36a00 calls 0x2683370, which calls
  0x1e400d0. That reader calls 0x1eb9d50 at 0x1e401b7, 0x1e4020b
  and 0x1e4025f. This independently supports the three OraclePx
  values in each row. The existing assets registration for 0x1eb9d50
  is unchanged. These edges do not establish which oracle each index
  represents or prove equivalence of the nested implementations.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33 and GNU readelf 2.42, run the following.
The [offline log](offline.log) gives compiler details and the exact
offline Cargo command. The crate uses rustc 1.95.0, checked overflow,
opt-level 3, 16 CGUs, ThinLTO, v0 names, two jobs and a no-op linker.
Initial export adds `--write` to verify.py and runs make catalogue
after registration. No captured program or build probe executes.

```sh
p=research/work-items/RE-007-risk-oracle-snapshot-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --control
python3 -B "$p/links.py"
python3 -B "$p/register.py"
make verify catalogue-check
```
