# RE-012 #3927 · Can 0x5a69f8e use a matched listing wrapper and error path together?

Node-runtime, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e68dfd13131d59f20dab06f015964ae2f9fb3a2c. Static ELF VAs.

## Reproduce

[build.sh](build.sh) uses the [directory probe](../probe), MIT
[roots.rs](roots.rs), vendored anyhow 1.0.86 and the same locked
dependencies as [bypass](../bypass/README.md). Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), release ThinLTO,
12 base codegen units, overflow checks and saved objects. Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. From root with fresh directories.
No captured or probe execution.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/listing
for d in work/r73A work/r73B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/listing.py" work/r73A work/r73B >work/listing-check73
    cmp "$q/offline.log" work/listing-check73
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The [checkpoint study](../../RE-009-node115-checkpoint-listing/README.md)
already matched the wrapper. The [prior alerter build](../bypass/README.md)
matched the I/O error family but emitted 197 bytes at the wrapper.
Here the read_dir iterator produces its set in a separate fallible rows
function. The projection uses rows(dir)? before filtering. The change
moves the captured directory pair from RSP+72 to RSP+96. The error
call field moves from +182 to +188. The same build now places the
203-byte wrapper and the five full error bodies, including the tail
jump during partial cleanup. This is evidence for the layout and
call boundaries. The source spelling is inferred.

[listing.py](listing.py) replays the caller and follows slot 0x64e09d0
to 0x15021d0..0x150229b. [records.json](records.json) contains full
object and target bytes, symbols, field offsets, FDEs, CFI, exception
tables and unequal candidates. [offline.log](offline.log) records the
digest and counts.

* +23 references 0x64e0970 → 0x5c9ca30. Opener tag 2 reaches the
  0x150228b call. Its PLT32 field names the very conversion compiled
  at 0x14cc980. That function calls 0x14cc070 and the table at
  0x63fa3a8 resolves to 0x14cb850 through its first slot.
* The normal destructor, partial drop 0x14c5540 and conversion failure
  path reference the same promoted I/O drop at 0x14c4d00. The check
  retains full symbol names across codegen units. It rejects slot +32
  in place of slot zero.
* +71 and +169 on success point to 0x15b5b00 and 0x15b59e0.
  Their source extents are 1,381 and 1,336 versus 242 and 274.
  Redirecting +169 to the sibling 0x15b58c0 fails placement. The
  [admission evidence](../../RE-012-node115-startup-directory-admission/README.md)
  establishes filter polarity. Placement alone cannot distinguish
  compiler twins before binding the projection target.

## Results and limitations

Two builds agree on six unique complete FDE and STT_FUNC comparisons.
Zero raw matches, 705 raw-equal bytes, 701/701 outside 32 four-byte
fields, 829/829 after placement using decoded destinations minus field
VA minus four. PC32, GOTPCREL and PLT32 only. Decoded CFI and object
exception bytes agree. The checker rejects one bit flipped per byte,
every destination shifted by one and both extent boundaries. The two
success-path mismatches receive no aligned comparison. The earlier
197-byte result remains in its packet. The reader, external callees,
the full alerter and the projection internals are open. No added
registry credit or gate change. Next isolate 0x1502320's length test
with the 0x1502420 error closure retained.
