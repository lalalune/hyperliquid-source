# RE-005 #3912 · Owned MessagePack leverage and isolated margin

Component action-wire. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ea9be65410. Which complete writers implement the two updates reached
from 0x2bcbbf0 and how do their layouts differ? All addresses are ELF VAs.

## Observations

The [prior dispatch record](../RE-005-i3912-action-rmp-fields/operands.tsv)
gives two edges. [census.py](census.py) verifies the payload adjustment of
eight bytes, tag and type string addresses, lengths, and direct destination
against the executable. The Rust wrappers independently produce the same
four string values per edge. The [raw records](census.json) include both
caller blocks starting at the first string load.

| Wire name | Call site | FDE record | Half-open text extent | Raw equal | Outside RELA |
| --- | --- | --- | --- | --- | --- |
| updateLeverage | 0x2bcdb6e | 0xd2bd3c | [0x25e3080, 0x25e3395) | 747/789 | 737/737 |
| updateIsolatedMargin | 0x2bcc252 | 0xd2bea8 | [0x25e4cd0, 0x25e4fdc) | 738/780 | 728/728 |

Both read a writer at tag descriptor +64. The flag at writer +27
selects fixmap 0x84 or fixarray 0x94. Map mode emits `type` then the
variant value. Array mode starts at the variant value. Each subsequent key
appears only in map mode. Both paths emit the three values in order.

* At 0x25e3147 the asset is a dword at payload +4. The flag at +8
  is loaded at 0x25e3167. The keys are `asset`, `isCross`, `leverage`.
  The final dword at +0 goes through 0x25e9f10 at 0x25e323d.
* At 0x25e4d97 the asset is at +8 and at 0x25e4db7 the flag is at
  +12. The keys are `asset`, `isBuy`, `ntli`. A qword at +0 goes
  through 0x25e8e80 at 0x25e4e84.
* Both test the asset writer result against 2. A mismatch bypasses
  the remaining fields. The final writer uses the same check. Both
  Boolean paths reserve one byte before converting the marker via
  0x25eab50. Eight calls per body reach 0x231e050 on capacity boundaries.

## Implementation and comparison

The independently authored [Rust probe](driver.rs) uses the field types
of the [compact JSON reconstruction](../RE-005-action-margin-25e3850/).
The NonZeroU32 niche, exact private types and unused config fields remain
inferred. The tag and asset key tests read the Boolean representation.
The ordinary Rust Boolean control has equal extents and differs at fixed
offsets 81, 82, 118 and 119 in each body. It checks zero and skips on
equality where the node checks one and skips on inequality. The two forms
agree for valid Rust bools. An earlier probe testing only the asset key
with ordinary bool differed at 118 and 119. Reserving before sampling
the length also matters. Sampling it first gave 785 and 776 bytes and
omitted the length reload on the slow path.

Two clean builds reproduce [the unlinked bodies](bodies.bin) and census.
Two distinct full FDEs, zero raw-equal functions, two relocation-qualified,
1,485/1,569 raw bytes equal and 1,465/1,465 equal outside 26 four-byte
R_X86_64_PLT32 operands with addend -4. Both linked bodies also match
outside those fields. Each object symbol is checked against the local
linked destination. The node destination is checked separately before
applying each binding to a scratch copy. This conditional placement
recovers all bytes. Flipping one bit in each fixed byte fails comparison.
Every masked mutation changes a checked destination. Truncations fail.
Both CIEs and FDE programs match excluding CIE distances and initial PCs.
Neither body has an LSDA, indirect call or vtable reference.

Marker::to_u8 matches locally including CFI. The local write_str,
write_uint, write_sint and reserve helpers have different extents, listed
in [offline.log](offline.log). The checker separately verifies the four
complete node bodies against the placed [rmp](../RE-002-node115-rmp-encode-link/)
and [reserve](../RE-002-node115-sort-reverse-link/) records. No helper,
dispatcher or twin credit. The local graph remains open. Next isolate the
CGU placement of the 650-byte string writer without losing the integer ABI.
No full-component denominator, integrated build, behavior or gate claim.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
rustc and Cargo 1.95.0, rustc 59807616e. [build.sh](build.sh) uses the
[locked harness](../RE-010-alt-action-deserializers/harness/Cargo.lock)
with rmp 0.8.14 and rmp-serde 1.3.0. Release dependencies use 16 units,
the probe one, ThinLTO, opt-level 3, overflow checks on and save-temps.
Only the compiler, build tools and static ELF readers run.

```sh
p=research/work-items/RE-005-action-rmp-margin-25e3080
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/margin85a
bash "$p/build.sh" work/margin85b
python3 -B "$p/census.py" --builds work/margin85a work/margin85b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/register.py"
make catalogue
python3 -B -m unittest tests.test_register_census_delta
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
