# RE-005 #3912 · Two Action decoders reached by MultiSigPayload

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 1960058ee1. The decoder harness, action crate and locked
dependencies used here are unchanged from e42ed7c80d. Can the 50-byte
excess in two of the Action readers from RE-010-alt-action-deserializers
be localized and removed without changing the Action layout?

## Evidence

ELF VAs, ends exclusive. The two callers are registered by
RE-005-i3912-decoders-unit-layouts and RE-010-alt-action-deserializers.
Each E8 is checked against its destination. The second column gives the
unwind record followed by the complete .text extent.

| MultiSigPayload caller and call | FDE and Action extent | Table | Raw | Fixed |
|---|---|---|---:|---:|
| 0x3a1f060 at 0x3a1f680 | 0xe02384, 0x36b8c90..0x36baeec | 0x79a3ac | 7770/8796 | 7676/7676 |
| 0x39b8f20 at 0x39b95ad | 0xe023d4, 0x36baef0..0x36bd1ef | 0x79a51c | 7936/8959 | 7839/7839 |

Both 92-entry tables dispatch index 27 to SpotDeployAction and 79 to
UserOutcomeAction. The four blocks start eight bytes before their call
opcodes. They pass the output address and buffered value to an outlined
reader. The 16 and 4 names of the two enums in the compiled wrappers
agree with the #115 string slices at 0x643f048 and 0x643fa38. These
slices are independent controls. The top-level callers do not load them.

| Index | First decoder E8 | Target | Second decoder E8 | Target |
|---|---|---|---|---|
| 27 | 0x36b9448 | 0x3b5bf90 | 0x36bb718 | 0x3b5c2e0 |
| 79 | 0x36b8e4e | 0x3b5e360 | 0x36bb125 | 0x3b5e6b0 |

## Implementation and controls

The offline MIT Rust harness normally gives 8846 and 9009 bytes. It
sets up a name, name length, variant array and count at each of these two
sites, 25 extra bytes per site. The negative records preserve the object
digests and name offsets. In a private source copy, build.sh asks Serde
to derive the same readers as inherent methods using remote Self and
delegates from two inline(never) Deserialize implementations. No fields,
discriminants or other readers change. This models the observed call
boundary. The original source attributes remain unknown.

The two independent builds reproduce both distinct STT_FUNC bodies,
the records and the direct-call comparison summaries. Neither function
matches raw. The 15,515 fixed bytes all match after excluding only
four-byte PC32, PLT32 and GOTPCREL operands with addend -4. Each function
has 92 byte literals, 86 string arrays and one jump table checked against
the target including every relative entry. The eight indirect calls in
each resolve to memcpy at 0x64df508. No vtable calls were found. Both
CIEs and CFI programs agree under the existing FDE comparator and neither
side has an LSDA. The checker rejects changed code, short bodies, swapped
table entries and a case change to the type key.

comparison.json records every direct destination, source symbol, helper
sizes and hashes and the comparison results obtained during object
replay. Of 93 direct call sites per function, 57 and 66 respectively
reach helpers that agree outside their own relocations and pass the
available data checks. This counts sites, including repeated helpers.
35 and 26 sites respectively differ in size. At the two remaining sites,
0x3a8cb60 differs by one fixed byte and 0x3962b50 by 2219. Those helpers
can have other build settings in their own packets. No helper, caller
or additional copy is registered here.

The four new call boundaries are among the size gaps. The compiled
66-byte wrappers call deserialize_enum, while the target callees have
835 or 1087 bytes. For 0x36b8c90 both inner deserialize_enum objects independently match
the corresponding 835-byte targets outside relocation fields. This does
not erase the extra wrapper frame. Their visit_enum destinations
0x3b2db30 and 0x3b4d880 measure 51810 and 12725 bytes against 1116
and 283 compiled. For 0x36baef0 both inner bodies measure 1114 against
1087. The visitor gaps are consistent with the earlier negative results
in RE-005-i3912-decoders-unit-layouts. The evidence covers the dispatchers only. No final linkage,
behavior, denominator or gate change is claimed.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
Run from repository root with new work paths. build.sh compiles the
locked harness offline and uses 16 codegen units with ThinLTO, saved
objects, overflow checks and opt-level 3. No binary is executed for
comparison. offline.log holds the compact build identities and results.
Use --write on the first object replay to regenerate the record.

```sh
p=research/work-items/RE-005-i3912-action-decode-outlined
bash "$p/build.sh" work/dec24a work/dec24
bash "$p/build.sh" work/dec24r work/dec24b
python3 -B "$p/check.py" --build work/dec24a work/dec24
python3 -B "$p/check.py" --build work/dec24r work/dec24b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses python3 -B "$p/check.py" --register followed by
make catalogue. Next isolate the two buffered enum readers so only
those two deserialize_enum instances inline into the wrappers.
