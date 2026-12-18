# RE-010 #3925 | SubAccountTracker map entries

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7cc35235ab. Can a typed Rust writer match the middle copy
of the two-map tracker and bind all its operands? Static comparison
only. No new intervals or gate request.

## Reproduce

From repository root on Linux x86-64 with fresh work/v28/{probe,c32,repeat},
rustc 1.95.0 (59807616e, LLVM 22.1.2), cargo 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-tracker-entry
d=research/work-items/RE-002-node115-trading-state-encoders
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
bash "$p/build.sh"
python3 "$p/check.py" >work/v28/entry.log
cmp "$p/offline.log" work/v28/entry.log
```

Use --write to regenerate binary comparisons and records.json,
--register via tools/vaults_registry_i3925.py then make catalogue.
The existing locked MIT probe provides User, SubAccount, SeqMap and
SubAccountTracker. As in RE-010-i3925-vaults-typed-tracker, preserve
the derived Pretty writer over a borrowed Vec and call collect_seq on
the underlying IndexMap by reference. In a scratch copy only, request
inline(always) on SeqMap::serialize and serde_core 1.0.229 collect_seq
to expose the entry boundary. ThinLTO, release overflow checks, 32
codegen units, serde_json 1.0.154, indexmap 2.7.1. No binaries run.
Both independent builds agree on the ELF, objects, RELA and frames.
Replay across paths ignores symbol spelling while preserving aliases.

## Observations

* The complete writer STT_FUNC and .text FDE span 573 bytes. It has
  one masked and one placed hit at ELF VA [0x366bd60,0x366bf9d).
  The object equals the archived SerStructFam42 layout probe despite
  replacing its nine-word and u64 fields with two ordered maps.
  The second field starts at +72. The unmodified inlining experiment
  in typed-tracker produced a 748-byte form at two different VAs.
* The 14 PC32, PLT32 and GOTPCREL fields have width four and addend
  -4. Write destination minus field VA minus four to each zero field.
  Raw equality rises from 523 to 573 bytes, or 551 to 573 against
  the existing partial placement. All 517 non-field bytes agree.
  The 24-byte CIE and 76-byte FDE agree after moving the CIE distance
  and initial PC. No LSDA or vtable operand here.
* Seven alternate key runs pass masking but have no raw hit. Reject
  every non-field low-bit flip, every shifted mask, altered displacement,
  shifted start and truncation. See records.json for edges and slots.

## Inference and limits

After inspection, blank the writer and both entry helpers for replay.
The 201-byte sub_account_tracker wrapper at 0x3d2b4f0 calls the writer
at +90. It shares the key, syntax, panic and reserve references of
the SubAccount writer 0x366b500, which supplies both overflow Locations.
Of eight adjacent runs choose the one nearest its n key, giving
0x79d256 and 0x79d26a. Check memcpy GLOB_DAT and RELATIVE targets,
including five serde_json source line and column pairs.

The 365-byte AgentTracker writer at 0x3be9d50 supplies the second
entry at 0x4643690 and a sibling at 0x46668f0. The only other
2532-byte FDE within four MiB of the sibling is 0x4650f90. This
proximity rule is a layout hypothesis. After placement the call
at 0x465143f to 0x366b500 corroborates the SubAccount value type.

The same-build reserve helper matches 0x43bd910 outside its three
fields. Both SerializeMap::serialize_entry bodies differ in extent,
2635 versus 2532 and 1900 versus 1751. No helper credit. At 8 codegen
units these were 1774 and 1217, at 24 and 64 they remained 2635 and
1900. The original inlining policy and full map ABI remain unknown.
Next test the call boundary of PrettyFormatter and the address
serializer in the two mismatched entries.
