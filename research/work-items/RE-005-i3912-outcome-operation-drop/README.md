# RE-005 #3912 · OutcomeDeployOperation cleanup inside ValidatorL1VoteAction

Action-wire, Linux x86-64 node #115 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6cd3e447ba. Can the unresolved tail of the vote cleanup be
tied to the operation enum by the same compiled object?

## Evidence

All coordinates are ELF VAs. At 0x26b4ca0 (FDE 0xd41940) the final slot
of the six-way table at 0x5f3478 reaches the E9 at 0x26b4ced. It jumps to
0x26b41f0. The dcopy entry for the parent points out that 0x46ee610
jumps elsewhere, to 0x46edf20. Neither parent earns credit here.

The same object contains both the vote drop and the 949-byte operation
drop it names. A second codegen unit emitted a 789-byte drop with the
same mangled name in the initial build. Selecting by name alone would
be ambiguous. The checker requires the same unit for caller and callee
and verifies the object relocation between them. It also checks direct
references at 0x26af2e2 in 0x26aede0 and 0x26b234a in 0x26b2250.

The complete FDE 0x112ef38 covers 0x26b41f0..0x26b45a5. The first
qword with sign bit set selects a slot after clearing that bit. Other
values select slot 8. Indices 0..11 use the relative table 0x5f3448,
larger indices branch to 0x26b446a. The object agrees on every slot.
This is an internal drop dispatch, independent of the wire tag encoding.

## Implementation and comparison

The two builds of RE-005-i3912-rmp-action-input include the Rust types
in src/node115-alt-trading-action-deserialize/src/outcome.rs and
vote_global.rs. Two distinct FDEs and both object bodies are recorded.
Only the operation drop is new. Its raw equality is 825/949 and all
817 fixed bytes match. The mask consists of a PC32 table, 17 PLT32
and 15 GOTPCREL references, four bytes each. CFI and the 88-byte LSDA
agree. The enclosing vote has matching CFI and no LSDA.

The GOT slots resolve to sdallocx and panic_in_cleanup. Three PLT32
fields reach the resume stub. Ten other edges match helper code outside
relocations. Four edges reach two 644-byte RegisterTemplateArgs drops
whose code differs at offset 68 onward. Both failures are retained.
No transitive or helper identity is claimed.

## Reproduce

From repository root with Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12.3 and pyelftools 0.33. Reuse the sibling's saved objects or
build fresh with its pinned offline lockfile. Only static analysis was
performed. Add --write on the first replay to regenerate the comparison.

```sh
p=research/work-items/RE-005-i3912-outcome-operation-drop
b=research/work-items/RE-005-i3912-rmp-action-input/build.sh
bash "$b" work/act25a work/act25depsa
bash "$b" work/act25b work/act25depsb
python3 -B "$p/check.py" --build work/act25a
python3 -B "$p/check.py" --build work/act25b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

offline.log records both object replays including the size, table and
cleanup controls. Register with check.py --register and make catalogue.
Next resolve the two template drops at 0x26b3d10 and 0x230ff80.
No gate change.
