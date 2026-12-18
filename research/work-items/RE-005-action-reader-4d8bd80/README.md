# RE-005 #3912 · MessagePack Action decoder at 0x4d8bd80

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 69bba5c980. This tests the
[open decoder question](../RE-010-alt-action-deserializers/) for one
specific copy. Does the 25-byte difference from 0x2bd6140 require
changing both SpotDeployAction and UserOutcomeAction?

## Evidence

0x4d8bd80..0x4d8e09d is one complete .text FDE. Calls from 0x4ad0505
and 0x4ad10c6 in 0x4acfff0 reach its first instruction. All addresses
are ELF VAs, ends exclusive. At 0x4d8bd8d and 0x4d8bda8 it loads type
and the expectation for an internally tagged Action. It calls 0x491de60
with ecx set to 1 at 0x4d8bdd8, tests the result at 0x4d8bde2 and
takes the dispatch path at 0x4d8be2a. The 92 signed displacements based
at 0x914c74 all reach decoded instruction boundaries and match the
compiled switch offsets. The indirect jump is at 0x4d8be89.

Entry 79 reaches 0x4d8bfb2. The result pointer is rsp+0x20 and the
content argument is rsp. A direct call at 0x4d8bfba goes to 0x57a6ad0.
The result is compared with 0x8000000000000003 at 0x4d8bfd1. Equality
branches to 0x4d8df84. The other arm copies 40 bytes at output offset
8 and sets eax to 0xd5. The 9,014-byte sibling at 0x2bd6140 instead
loads UserOutcomeAction at 0x2bd6372, supplies the variant list and
passes lengths 17 and 4 to 0x2004440. The difference is specific to
this site in the normalized instruction comparison.

## Implementation and comparison

[build.sh](build.sh) uses the existing RE-010 locked decoder harness.
In a scratch copy it asks Serde to derive the UserOutcomeAction
reader as an inherent method and forwards the Deserialize trait method
to it with inline(never). This retains the four derived variants and
leaves SpotDeployAction untouched. It is sufficient to reproduce this
parent body. It does not identify the original annotation or close the
outlined helper. A field-level deserialize_with experiment instead
grew the frame from 0x158 to 0x188 and produced 9,025 bytes.

The [replay](offline.log) compares [object text](bodies.bin) across four builds.
One of one target windows is relocation-qualified, zero raw-equal.
7,955 of 8,989 bytes match raw and 7,861 of 7,861 match outside the
282 four-byte fields, all addend -4. The linked symbol has the same
length, CIE bytes and CFI instructions, with no LSDA. There are no
identified vtable references. [census.json](census.json) records every
field, destination and helper status.

* PC32 covers 93 byte strings, 87 arrays of string pointers and lengths
  resolved through .rela.dyn, and the switch. All compare in full.
* In dec-manual the 93 PLT32 calls include 67 where the compiled callee also matches
  outside its own fields. For 20 more, the verifier checks a separate
  existing object comparison against the target. These do not repair
  the different callees in this build. Eight GOTPCREL calls resolve
  to the memcpy import at 0x64df508.
* Two compiled Action bodies share bytes and masks, differing in the
  first MessagePack call. The 2,263-byte candidate is retained for the
  operand report. Its peer uses a 2,068-byte reader. Neither reproduces
  the 2,264-byte 0x491de60. That address has a separate RE-002 witness.
  No extra credit for the other symbol or other target copies.
* Six direct calls have no matching body in this comparison or the
  selected separate records. The 66-byte compiled UserOutcomeAction
  reader supplies splitOutcome, mergeOutcome, mergeQuestion and
  negateOutcome, whereas 0x57a6ad0 spans 1,087 bytes. The other five
  are 0x571e250, 0x56cfd70, 0x56aa8a0, 0x56e71a0 and 0x56c4d20.

Changing the absolute Cargo path can affect merging of codegen units.
Two more builds under dec-verify gave the same Action bytes, relocation
list, operand destinations and unwind. Three compiled helper bodies
changed. 0x573d550 loses its same-build match and uses a separate
witness. 0x573d970 and 0x56f81d0 gain same-build matches, giving
68 direct matches, 19 separate and the same six open. This resolved
a failed replay that assumed identical helper placement. The verifier
keeps the dec-manual records and the three dec-verify differences.
The exact helper split is specific to the measured paths.

The controls reject the 9,014-byte sibling, one-byte extent changes,
all single-byte XOR-1 mutations including call displacements, all
individual relocation omissions and a one-byte shift of each switch
entry. These are static comparison controls. They establish no runtime
error behavior, recursive call closure or linked placement. No gate
change. Next compare 0x57a6ad0 with the inner ContentDeserializer enum
reader and trace the other two uses of that helper.

## Reproduce

From the repository root on Linux x86-64 with a fresh build directory,
rustc and Cargo 1.95.0, GNU binutils 2.42, Capstone 5.0.7 and Python
3.12.3 with pyelftools 0.33. Offline release builds use ThinLTO, 16
codegen units and overflow checks. No linked probe or capture execution.

```sh
d=research/work-items/RE-005-action-reader-4d8bd80
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
bash "$d/build.sh" work/aw27/dec-manual
bash "$d/build.sh" work/aw27/dec-verify
python3 -B "$d/census.py" work/aw27/dec-{manual,verify}/{build,repeat} >work/aw27/action-replay
diff -u "$d/offline.log" work/aw27/action-replay
objdump -d -Mintel --no-show-raw-insn --start-address=0x4d8bd80 --stop-address=0x4d8e09d artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x2bd6372 --stop-address=0x2bd63a3 artifacts/node/115/hl-node
```

To reproduce the field control, omit the user.rs changes in the scratch
tree. In lib.rs annotate the UserOutcome tuple field with
`#[serde(deserialize_with = "read_outcome")]` and append the following.
Build with the same flags in a fresh target directory and inspect the
Action deserialize symbols using nm -S.

```rust
#[inline(never)]
fn read_outcome<'de, D: serde::Deserializer<'de>>(input: D) -> Result<user::UserOutcomeAction, D::Error> {
    user::UserOutcomeAction::deserialize(input)
}
```

Append --write to regenerate, --register for register_census_delta in
fp-action-wire, then run make catalogue.
