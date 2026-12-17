# RE-002. String poll_data in the HTTP body dispatch table

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [dispatch probe](../RE-002-node115-hashbrown-dispatch-slots-raw/)
covers three matching methods at offsets 32, 40 and 48 of table 0x6430520.
The method at offset 24 leads to .text FDE 0x2ce1c90..0x2ce1d6a. Its
compiler counterpart is the MapErr adapter for String using http-body
0.4.6. Both bodies inspect the length at receiver offset 16. For a nonempty
string they take the allocation and reset the receiver to an empty string.
The full-capacity branch selects a bytes vtable by pointer parity. The
other branch allocates a 24-byte shared descriptor.

The unmodified [compiler section](bodies.bin) matches 186/218 bytes.
The eight unresolved four-byte fields name three bytes vtables, allocation
and allocation-error helpers, Shared drop glue, unwind resume and cleanup
panic. [Comparisons](records.json) preserve each field, full symbol,
raw differences, extent and digests. 186/186 bytes outside those
fields agree. The strongest of the other 124 same-size FDEs matches
only 24 such bytes. Removing any field breaks qualification. A one-bit
change in each of 218 positions tests the precise scope of the mask.
This is a qualified comparison only. Source type, crate version and
field destinations remain hypotheses. No linked image or milestone claim.

## Offline replay

Follow the [dispatch build instructions](../RE-002-node115-hashbrown-dispatch-slots-raw/README.md)
including the compiler replay. Use its fresh probe directory and repeat
for a second independent build. See [offline output](offline.log).

```sh
p=research/work-items/RE-002-node115-hashbrown-string-body-qualified
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare_poll.py" "$build/probe"
```
