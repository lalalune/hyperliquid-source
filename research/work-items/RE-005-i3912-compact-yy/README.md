# RE-005 #3912 compact VoteGlobalAction YY at 0x512a040

Action-wire, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline f1027c6834. Does the compact tagged writer inline the nested
optional vote? One complete serde dependency window. No gate change,
first-party credit, helper registration or twin claim.

## Evidence

All addresses are ELF VAs with exclusive ends. In
[0x53affb0, 0x53b2db0), 0x53b16c7 advances the payload pointer by eight.
The caller loads VoteGlobalAction at 0x454da0, YY at 0x924a5d,
lengths 16 and 2 and variant index 94 before calling 0x512a040
at 0x53b16f3. The [pretty variant packet](../RE-005-i3912-pretty-vote-variants/)
also checks the caller against compiled Rust and reports the earlier
654 and 962 byte candidates. The bound here is [0x512a040, 0x512af46).

After the tag helper at 0x512a099 the writer tests the compound tag and
the key state. It escapes the inner key via 0x50a3510. The comparison
at 0x512a161 selects null for 0x8000000000000014. For valid other
inputs the code at 0x512a191 adds 0x7ffffffffffffff3 to the first word,
selects index 5 for unsigned words at or below 0x800000000000000c, and
uses signed offsets from 0x91b23c. The seven compiled table destinations
agree with the ELF. No claim for arbitrary invalid Rust values.

| Index | Body offset | Observed tag and data |
| --- | --- | --- |
| 0 | 0x175 | D, string |
| 1 | 0x593 | Q, 20 bytes at +9 through 0x4e1c250, flag at +8 |
| 2 | 0x280 | C, text and hex |
| 3 | 0x3f7 | P, text and flag |
| 4 | 0x23d | G, shares text and flag path |
| 5 | 0x696 | O, calls 0x50c5a90 at 0x512a75b |
| 6 | 0x72e | E, token, technicalStaker, treasuryStaker, treasuryEvmAddress, evmRebalanceContract |

The first two E staker fields share 0x506d150. The address fields
share 0x51317f0. The writer passes the compound by address to 0x5131820.
The panic locations resolve to serde_json/src/ser.rs at 641:42 and
747:42 by path suffix and coordinates. Absolute source paths differ.

## Implementation and comparison

[yy.rs](yy.rs) models Option of ValidatorL1VoteAction from the table,
field layouts and calls. Rust names, wrappers and inlining choices are
inferences. The roots retain the tagged serializer, operation writer
and Vec reserve instantiation. [build.sh](build.sh) stages the locked
RE-010 harness with the repository action crate. [specialize.py](specialize.py)
adapts isolated MIT serde and serde_core 1.0.229 and serde_json 1.0.154
copies. This compact borrowed Vec probe outlines the tag, uses the
compact operation probe's string writer, consumes the last map entry
without storing unused state and borrows the compound to finish E.
These methods assume infallible compact Vec writes. Other formatter
and map implementations are outside this probe. Passing references to
the tuple field and token via the E helper reproduces the earlier address
calculations at 0x512a643 and 0x512a7de. The consuming end control
generates 3,857 bytes and copies the 16-byte compound before the call.

Two clean builds reproduce [bodies.bin](bodies.bin), the unlinked
STT_FUNC, and [census.json](census.json). [offline.log](offline.log)
shows 3,530/3,846 raw bytes and 3,474/3,474 outside 70 PLT32, 21 PC32
and two GOTPCREL fields, each four bytes with addend -4. One qualified
FDE, zero raw-equal FDEs. The check resolves every operand against
reviewed destinations, including the relative panic slot. It rejects
both one-byte extent changes and 3,846 individual XOR-1 mutations.
Both objects have 16 matching CFI rows and no LSDA. No vtable operand
was identified.

Seven of eleven distinct helper targets agree outside their own fields.
The tag at 0x509a2b0 gives 522/524 source/target bytes, O at 0x50c5a90
5,021/8,315, token at 0x5079ee0 475/486 and staker at 0x506d150
497/418. At 0x5131829 the target loads the writer before testing the state.
The initial borrowed close reversed those two instructions, differing
at fixed offsets 9 through 16. Reborrowing the writer first reproduces
all 149 fixed bytes in the 169-byte close.
The [separate operation build](../RE-005-compact-operation-50c5a90/)
qualifies O independently. The parent comparison does not establish
generic type identity, recursive closure, final placement or ELF identity.
Next isolate the two-byte size difference in the tag helper.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12, pyelftools 0.33,
GNU binutils 2.42. ThinLTO, release optimization, overflow checks,
13 dependency units and eight final units. Static only. No target
or probe execution. Run from the repository root with fresh directories.

```sh
p=research/work-items/RE-005-i3912-compact-yy
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x512a040 --stop-address=0x512af46 artifacts/node/115/hl-node
objdump -Mintel -d --start-address=0x53b16c7 --stop-address=0x53b16f8 artifacts/node/115/hl-node
for i in e f; do bash "$p/build.sh" "work/yy146$i" >"work/yy146$i.log" 2>&1; done
python3 -B "$p/census.py" work/yy146{e,f} >work/replay146.log
diff -u "$p/offline.log" work/replay146.log
python3 -B -m unittest tests.test_action_wire_compiler_windows_115 tests.test_action_wire_i3912_direct_serializers_115
```

Initial recording used --record then --register via upsert_windows
in the action-wire shard, followed by make catalogue.
