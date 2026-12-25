# RE-010 node 115: outcome venue handlers, partial (no byte match)

Component exchange, issue 3919. Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the node is read,
never run.

**Result: partial.** This packet localizes four functions on the exchange-p02 list. It gives
their behaviour and layouts, and two Rust probes whose builds come within 1 to 11 bytes of the node's sizes.
No probe is byte-identical and none is the same length, so **no window is registered** and nothing is credited.

| Node FDE | Bytes | Role (inferred) | Probe function | Probe bytes | Equal normalized instructions |
| --- | ---: | --- | --- | ---: | --- |
| 0x420e150..0x420e465 | 789 | lookup of an active outcome deployer by venue name, out-of-line copy | probe-venue deployer_by_name | 796 | 49 of 192 |
| 0x420db30..0x420de88 | 856 | the same lookup inlined, returning only the address | probe-venue check_venue | 867 | 56 of 208 |
| 0x55da6f0..0x55daa1f | 815 | activate_outcome_deployer, first exchange layout | probe-activate activate_outcome_deployer | 816 | 158 of 195 |
| 0x55daa20..0x55dad4f | 815 | activate_outcome_deployer, second exchange layout | probe-activate activate_outcome_deployer | 816 | 158 of 195 |

Numbers come from offline.log (compare.py). Normalized means call and branch targets and rip-relative displacements
blanked; register names are compared, so a register swap counts as a difference.

## Observations (offline.log, disassembly)

- 0x420e150 and 0x420db30 both walk the map at +0x140 of their fourth argument. It is the tree-or-ring map of the
  RE-010-node115-exchange-outcome-deployer packet: the ring capacity holds the tag (i64::MIN selects the BTreeMap at
  +0x148), ring entries are 0x68 bytes. Tree steps call 0x37c4200 (btree_map::Iter::next, registered rust-alloc,
  9 direct callers); ring steps are inline, and there is a separate ring-only loop.
- The row match compares the length at entry +0x28 (value +0x10) with the name length, then bcmp through GOT 0x64df9f8.
  A row is accepted when byte value+0x4c is set (0x420e150 tests cmp 1, 0x420db30 tests cmp 0).
- Both build Error 0x191 with the 13-byte text invalid venue, also on success, and then drop it through 0x42320d0. On
  success 0x420e150 writes tag 0x1a2, the 20 key bytes at +8 and the value pointer at +0x20. 0x420db30 writes the
  address at +2. Its error path copies only bytes +2..+0x1c of the error, the same shape the outcome-deployer packet
  explains.
- Direct callers (byte scan): 0x420e150 from 0x3c09cda only; 0x420db30 none (reached by pointer or tail).
- 0x55da6f0 and 0x55daa20 are equal except for state offsets (+0x4e1c / +0x42ac frozen flag, +0x14d8 / +0x968 user
  table, +0x1330 / +0x7c0 name index) and the stake check they call (0x55cfa30 / 0x55cf5d0). Callers 0x59f7288 and
  0x59f70a8. Order: frozen flag gives 0x108; for a nonzero user, the user table lookup 0x4ef4480 with a LazyLock default
  (a GOT-loaded static, mov r13 at 0x55da780) reads a class byte at +0x3c: class 4 needs +0x7b8, otherwise +0x7b9 or class below 2, else 0x180; byte
  +0x2a8 gives 0x193 reason 7; then error 0x191 with the texts deployment disabled (+0x2aa not 1), invalid outcome
  deployer (zero user), already activated (0x420d5f0 on the tracker at +0xd8), invalid deployer (+0x230 not below
  +0x270), duplicate venue name (GOT 0x64e7d18 with the name, +0x1330 and +0x90); then the stake check with class 3,
  then 0x420d7f0(user, copy of the time at +0x60, name, tracker). Ok is tag 0x1a2.

## Inferences

- 0x420e150 is the out-of-line body of an inner lookup returning Result<Found, Error> with Found = (address, row
  reference), written in the probe as find, filter, map, ok_or. 0x420db30 is an outer function that maps it to the
  address, like check_outcome_deployer at 0x420e470. All names are ours.
- The deployer row value starts with the venue name as a String and has the active flag at +0x4c.
- 0x55da6f0 / 0x55daa20 are one generic handler instantiated for two exchange state types.

## Build devices (not claims about the node)

- probe-venue: tree_next is an inline(never) wrapper standing in for the out-of-line btree_map::Iter::next (a plain
  call to std's next was imported and inlined in every unit and LTO setting tried). The lookup has a const parameter
  SITE so that one instance is inlined into check_venue and another stays out of line, as in the node.
- probe-activate: the callees are stand-ins kept out of line with black_box; offsets and error tags follow the node.

## Unknowns and what still differs

- probe-venue: the node merges both iterator setups into one store block and re-tests the tag before the ring loop,
  keeps the name pointer in r15 and leaves the bcmp GOT load in the ring loop; the probe enters the ring loop
  directly and spills the name pointer. Changing lto or codegen-units in the probe did not close the gap (tried during the worker run, not recorded in this packet).
- probe-activate: the node tests +0x7b9 before class below 2 in a branch chain (the boolean and match forms tried during the
  worker run, not recorded here, gave class first or a switch); it copies the time after the stake call into its own stack slot (frame 0xb8); LazyLock closure
  slot placement differs.
- Exact source types of the rows and of the exchange state.

## Reproduction

    python3 -B research/work-items/RE-010-i3919-exchange-venue-partial/compare.py BUILD_DIR --callers

Builds both probes with Rust 1.95.0 offline (--locked) and prints the comparison. offline.log holds the output.
This packet closes no gate.
