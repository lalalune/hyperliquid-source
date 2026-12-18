# RE-012 #3911 | Can the 791-byte frame call the pair collector?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 34876bfa58 with the delay table, parent drain, sequence and
joined packets. All addresses are ELF virtual addresses. Static evidence
only. No added window or gate credit.

## Observation

The [older frame](../../RE-012-i3911-a-delay/README.md) recovered the
outer bytes using a map. Its collector was 1,037 bytes. The
[sequence](../sequence/README.md) recovered the 2,988-byte collector
using pairs, but its outer frame was 773 bytes. The
[joined build](../joined/README.md) reached the same collector from a
1,305-byte drain with an intervening 813-byte frame.

The [new link](records.json) follows the direct call at 0x4771af3 into
[0x47744e0, 0x47747f7). The timestamp argument at 0x4774531 is a pointer
to the event. The call at 0x4774634 receives the iterator beginning at
rsp+0x20. The complete collector and its references to the escaped key,
pair delimiters and payload at 0x4771750 pass the sequence checker.
On success the frame snapshots the separate timestamp argument before
the capacity check at 0x4774706. Equality at 0x4774709 reaches the
reserve call at 0x4774790. The LF store at 0x477470b uses the reloaded
length after growth. The call at 0x4774721 passes the saved length plus
one to 0x14c37f0. On encoding error the frame can reach 0x4775060
at 0x4774681 without writing a record.

## Reconstruction and comparison

[The Rust event](event.rs) retains the original event layout. A borrowed
time adapter provides a separate timestamp entry. A borrowed pairs
wrapper implements IntoIterator by returning the original ring or tree
iterator. The writer resides in its own module and retains the I/O error
drop address. These are source hypotheses, including the module split.
The [builder](build.py) uses the locked joined dependencies with
serde_json 1.0.152 and raw_value, 2 location units, 16 report units and
a 16-unit ThinLTO link with --emit-relocs. The report library alone uses
-Crelocation-model=pie. Optimization level 3 and overflow checks apply.

| Entry | Complete bytes | Raw equal | Equal outside fields |
| --- | ---: | ---: | ---: |
| 0x47718a0 drain | 1305 | 1211 | 1205/1205 |
| 0x47744e0 frame | 791 | 743 | 735/735 |
| 0x4776230 pair collector | 2988 | 2908 | 2888/2888 |
| 0x14c37f0 record | 171 | 143 | 139/139 |
| 0x4775060 frame error | 209 | 189 | 189/189 |
| 0x14c4d00 stream error | 209 | 189 | 189/189 |

Two links reproduce [all records](records.json). The [checker](check.py)
uses complete symbol and FDE bounds. For the frame, record and both
error bodies it checks all 14, 8, 5 and 5 four-byte .rela.text fields,
respectively, including PLT32 section addends, GOTPCREL slots, the
indirect tail jump in each error body and the unwind import. It rejects
one low-bit flip at each position and both one-byte length changes.
The CFI comparison inherits the parent CIE personality displacement
exclusion. The frame agrees over 39 LSDA bytes plus a zero padding byte
with six call-site rows. The error bodies agree through both 14-byte
tables. The record has no LSDA. The two different linked error bodies
reach the same sized free slot. The drain uses the frame's copy for its
0x14c4d00 call, while the record has a second copy. That placement
difference remains open. The two native reserve addresses also still
share a single rebuilt function.

## Controls and limits

* Without the pairs wrapper the frame grows to 805 bytes. The collector
  still qualifies. Returning the same iterator through IntoIterator
  lets this compiler share the stores between the two representations.
* With the report library's default relocation model, the timestamp
  call goes through a slot and the frame is 792 bytes. The full parent
  checker passes in that control, including the 332-byte table.
  In the PIE links the table calls driftsort_main directly instead of
  through 0x64eb170 at 0x476bf37. This leaves 331 bytes. The PIE drain
  comparison checks all field offsets, CFI and the table, frame and
  error edges. It does not claim the parent's full transitive checks.
* [Tests](cases.rs) exercise the actual Event serialization with a
  fractional timestamp, lengths 127, 128 and 129 before LF and a 65-row
  ordered tree. Both tests pass. These are reconstruction controls.
  The static pair evidence comes from the native collector instructions.
* 0x4779470 is 336 bytes. Its rebuilt call goes to a 40-byte adapter
  calling a separate 306-byte collect_str. The numeric entries, allocator,
  cold write, flush and remaining cross-crate placements remain open.
  The original schema in net-utils remains pinned by earlier evidence.
  Next test whether the timestamp adapter can be folded into one
  serializer while preserving the indirect table sort.

## Offline replay

Run from the repository root on Linux x86-64 with rustc 1.95.0,
LLVM 22.1.2, Python 3.12.3 and GNU objdump 2.42. Only the independent
test harness executes. The four drivers are compile-only.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/frame
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x47744e0 --stop-address=0x47747f7 artifacts/node/115/hl-node
python3 -B "$p/build.py"
python3 -B "$p/check.py" >work/frame-check.log
diff -u "$p/offline.log" work/frame-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
