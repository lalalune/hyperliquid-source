# RE-005 #3912 · VoteGlobalAction B reads and writes Option<AssetWire>

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire, serde_core 1.0.229 dependency.
Which wrapper is buffered for the second element of B? All addresses
are ELF VAs. New registrations cover [0x50a3240, 0x50a333a) and
[0x4d45240, 0x4d45326).

## Evidence

The [object and target comparisons](census.json) retain the tag load
and three calls of each B path. Each load into r9 points to the B at
0x9249f2. The second element is at payload +8. The four occurrences
below collapse to two field writers and one option writer.

| VoteGlobalAction FDE start | B load | Second field call | Field writer | Option call |
| --- | --- | --- | --- | --- |
| 0x53affb0 | 0x53b20ed | 0x53b216d | 0x50a9b20 | 0x50a9b39 |
| 0x53bf840 | 0x53c197d | 0x53c19fd | 0x50a9b20 | 0x50a9b39 |
| 0x53b7790 | 0x53b9af5 | 0x53b9ba7 | 0x50a9a30 | 0x50a9a4c |
| 0x53ba900 | 0x53bcc65 | 0x53bcd17 | 0x50a9a30 | 0x50a9a4c |

The field writers load the discriminant and value as adjacent dwords.
At 0x50a3247 the shared function compares esi against one. Other values
take 0x50a32df, storing tag 14. This machine branch does not establish
that invalid Rust discriminants are permitted. The present path stores
tag 3 and edx at +4. After a 64-byte allocation it boxes this Content,
stores tag 19, a pointer to 0x91bfe2 and length nine, and a second box
yields tag 15. The nine bytes are AssetWire. Both null allocation
paths request alignment eight and size 64 from the allocation error
handler. Landing pads use the drop at 0x50f0be0.

The [shared serializer model](../../../src/node115-alt-trading-action-serialize/src/vote_global.rs)
at this revision has B(User, Option<Unvalidated<u32>>). The control
compiles that projection under the same flags. It gives a 30-byte option
function and a 231-byte serialize_some with the literal Unvalidated.
The difference persists even though both wrappers contain a u32.
[main.rs](main.rs) limits the correction to an isolated B instantiation.
This does not identify the first field independently or establish a
difference in final JSON text. The shared model and its dependent
evidence are unchanged.

## Implementation and comparison

[build.sh](build.sh) reuses the locked RE-010 alt-action harness and the
repository's User and AssetWire types. Scratch copies outline Option
serialization and tuple field writes. An append function in serde keeps
grow_one external to the driver. ThinLTO uses 13 dependency units and
two final units, release optimization and checked overflow. These code
generation choices are sufficient for the comparison.

The two clean builds agree. The option STT_FUNC matches its exact
250-byte FDE in 212 raw bytes and 210/210 outside ten recorded four-byte
PC32, PLT32 and GOTPCREL fields with addend -4. Zero raw-equal bodies.
The [replay](census.py) resolves the anonymous literal across object
files and follows both caller symbols to the same option symbol.
It checks all destinations with the [buffered field routines](../RE-005-buffered-fields-50b22c0/).
The 204-byte JSON and 226-byte MessagePack witnesses also qualify
(185 and 207 raw bytes). They occupy bytes 250 through 679 of bodies.bin.
Both have existing registry entries. The latter currently has a
foundation allocation under node115-fp-i3912-alt-u10-50a9a30.
This packet supplies caller evidence and leaves ownership unchanged.

[Offline checks](offline.log) include one-bit mutations at every byte,
one-byte extent errors in both directions, equal decoded CFI and raw
LSDA comparisons. The 1,005-byte Content drop, panic and allocation
error functions qualify outside their fields in this build. The two
callers' growth helper differs at 88 versus 100 bytes. The malloc
implementation, unwind runtime, transitive calls, original link and
full dispatch remain open. No vtable reference identified here.
No caller, helper, twin, first-party or gate credit.

A concurrent [pretty JSON reconstruction](../RE-005-i3912-vote-global-asset/)
at 0x4675a10 (6ba605ccaf) independently identifies the same wrapper.
That distinct writer is outside this packet.

## Independent read path

The [RE-008 global vote harness](../RE-008-alt-global-votes/harness/)
calls the variant CancelUserOrders. In scratch, [read.sh](read.sh)
changes only its second field to Option<AssetWire>. The unmodified
control keeps Option<Un<u32>>. In both builds the 3,207-byte any_inner
at 0x48a78c0 qualifies outside relocation fields. Its call at 0x48a7d7a
selects the option reader via a PLT32 reference. Following that reference
distinguishes the models even though both candidate readers are 230 bytes.

The target checks +0x20 for a cached marker. When it needs a byte and
+0x18 is zero it returns tag 0 and 0x6497718. Its 24-byte record agrees
with the object, including the 27-byte message "failed to fill whole buffer"
at 0x90e37c via a dynamic relative relocation in the ELF and an absolute
pointer relocation in the object. Otherwise it consumes a byte at +0x10
or uses the cached marker. Nil (0xc0) stores None at result +4. Other
markers are cached for the newtype call at 0x4d452e8. Success returns
tag 9 with Some at +4 and the dword at +8. A failed child result is
copied in full (32 bytes).

The control has one fixed difference at +0xa4, passing eleven for
Unvalidated. The target passes nine for AssetWire at 0x91bfe2. With
AssetWire, two clean builds match 218/230 raw and all 218 fixed bytes.
Two PC32 fields resolve to the record and name, and PLT32 to 0x479b490.
The referenced AssetWire visitor qualifies over its full 768 bytes
outside relocations. A MarginTableId visitor also matches this helper's
fixed bytes, so the symbol and literal matter. Reader CFI agrees on 11
rows and neither side has an LSDA. The reader starts at offset 680 in
bodies.bin. The caller and helper checks leave their own relocation
targets and tables open. These observations support the newtype identity
in this specialization. They do not establish the intended business
meaning of B, original type spelling or a change to final wire bytes.

## Reproduce

Repository root on Linux x86-64, Rust/Cargo 1.95.0, Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and binutils 2.42. Fresh build paths.
No target or driver execution.

```sh
p=research/work-items/RE-005-optional-asset-50a3240
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x50a3240 --stop-address=0x50a333a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4d45240 --stop-address=0x4d45326 artifacts/node/115/hl-node
bash "$p/read.sh" oread80
bash "$p/read.sh" oread80rep
bash "$p/read.sh" oread80ctrl control
for run in first repeat control; do CARGO_BUILD_JOBS=5 bash "$p/build.sh" opt80$run "$run"; done
python3 -B "$p/census.py" work/opt80first work/opt80repeat work/opt80control >work/option-replay.log
diff -u "$p/offline.log" work/option-replay.log
python3 -B tools/byte_window_overlaps.py
```

Use --write to regenerate evidence and --register for the fp-action-wire
shard through register_census_delta and byte_windows_io. Follow with
make catalogue and make verify catalogue-check.
