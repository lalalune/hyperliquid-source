# RE-012 #3911 | When does the writer drain delays and flush?

Transport, Linux x86-64 node #115 only. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c98a48bb5d73805b547a11e9edffa4c8d25738d2 plus the
[delay table packet](../RE-012-i3911-delay-table/). Static ELF VAs.

## Evidence

The [writer callback](../RE-012-node115-lock-report-key/) at 0x4fcaf96
takes r15+48 and calls through 0x64e70a0, relocated to 0x47718a0.
[records.json](records.json) checks this edge, the complete FDE
[0x47718a0, 0x4771db9), native bytes, linked symbol and its relocations.

* The call through 0x64e0008 at 0x47718cf receives state+0xd0 and
  the first time sample. It runs even for zero rows. Only a true result
  together with a nonzero count at +0xc8 continues past 0x47718e7.
* The stores at 0x4771902 and 0x4771910 replace the four words at
  +0xb0 before the call to 0x476be20. The checker verifies both halves
  of the empty table at 0x64965a8, including the relocated pointer
  to 16 bytes of 0xff at 0x450150. The old iterator has a 48-byte
  bucket stride. A second sample at 0x477199a supplies 12 bytes at
  rsp+0x88, with the table at rsp+0x98.
* Rotation through 0x64e0f80 precedes the stream test at 0x4771a05.
  On the absent sentinel, a nonempty allocated path is released
  without installing a stream. On replacement, 0x14c3b30 precedes
  0x4770570, then stores update day (+0x98) and hour (+0xa8).
* After 0x47744e0 returns, the sample goes to +0x9c. A nonzero byte at
  +0xaa, the byte through 0x64e0f88 and another stream presence check
  gate the calls to 0x14c3950 and 0x1533e80. Zero in RAX skips the
  error path. Otherwise 0x4771b3f stores the returned word at rsp+24,
  and 0x4771b49 passes its address to 0x14c4d00. Both arms release
  the event. An unwind from the second time sample drops only the table.
  The error cleanup region ends at offset 0x2ae.

## Implementation and comparison

The [Rust model](src/lib.rs) uses an owning HashMap iterator, a timestamped
event and optional writer. The hasher and source type names are inferred.
The table source is the MIT delay table model with private build. The
[boundary crate](location/src/lib.rs) reuses the location model and
src/node115-base/src/liner.rs with an inline writer accessor, as supported
by the [lazy writer comparison](../RE-001-node115-foundation-liner/).
The clock, tick, rotation, stream preparation and record serialization
are opaque call boundaries. Black boxes retain their ABI and possible
unwind paths. Their return values are harness choices. The driver takes
function addresses only. No captured program or file writer is run.

One complete registered window, zero raw-equal bodies, one qualified.
Both builds emit identical [linked bytes](rebuilt.bin). 1,210/1,305
bytes agree literally and 1,205/1,205 outside 25 four-byte fields agree.
Each displacement is from .rela.text. The checker verifies the instruction,
destination, GOT referent or data, repeated bindings, section addends and
unwind import. The three loads of the deallocator supply calls via r15 at
0x4771c37 and 0x4771ce6 and r12 at 0x4771d4c. The flush flag is in BSS
in each image. Its stores and runtime value remain open. A one-bit change
at each of the 1,305 byte positions fails the combined comparison.

The FDE instruction programs match. CIEs match after removing the indirect
personality displacement. The checker follows it via 0x64efa28 to
0x5cad7b0, whose 1,439-byte body agrees outside 13 link fields. The LSDA
from its header through the action and filter bytes matches (56 bytes,
eight rows). No unwind address placement or transitive binding claim.

A shared error destructor without a trait object root promoted the argument
to a value (288 versus 289 instructions). Retaining Debug dispatch and
ending the temporary stream borrow before flushing recovers the address
and stack offset. Calling the upstream accessor across crates produced
a six-byte indirect call and lost a padding byte. A local accessor
inlining the writer restores the five-byte direct call. Exporting build
also introduced a six-byte call. With a private build the drain matched
(1,209 raw), but the table shrank to 326 bytes. Both return paths lost
the move from RBX to RAX. Retaining its address in the driver restored
both moves but made the caller indirect. Keeping the address in a
non-inlined library root preserves the return ABI and direct call.

Both final links simultaneously recover 0x476be20 (298/332 literal,
292/292 outside ten fields) and the drain. The table CFI now matches
without the four extra trailing NOPs of the separate build. All six
decoded call-site rows and ten operand bindings are checked again.
The table keeps its original registration. Its collector still differs
(1,772 versus 1,788).

## Results and limitations

Seven of fifteen distinct executable helpers other than Resume agree
outside their own relocations. These are the delay table, lazy writer, error drop,
B-tree iteration at 0x4766510, table and event cleanup at 0x47700a0
and 0x4770350, and panic in cleanup. No duplicate helper credit.
The other eight differ in extent. In addition to the five opaque boundaries
those are writer release (213 versus 456), flush_buf
(346 versus 325) and sized deallocation (165 versus 152). Helper bytes,
sizes and hashes are retained without masking unequal extents.
The Debug object retains drop glue. It gives no vtable identity evidence.
The packet leaves component ownership, full data and call closure,
link placement and the identity gate open. Next compare 0x4770570
with flush shared across both writer release and explicit flush.

## Reproduce

Run at the repository root on Linux x86-64 with Rust 1.95.0, LLVM 22.1.2,
Python 3.12.3 and GNU objdump 2.42. Cargo uses only locked, vendored
dependencies, ThinLTO, overflow checks, 16 report and two location
codegen units. See [offline.log](offline.log) for hashes and test output.
The Rust controls check the observed offsets and absent-stream boundary.

```sh
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x47718a0 --stop-address=0x4771db9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4fcaf96 --stop-address=0x4fcafa0 artifacts/node/115/hl-node
bash "$p/build.sh"
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial registration only, use `python3 -B "$p/check.py" --write --register`
and `make catalogue`.
