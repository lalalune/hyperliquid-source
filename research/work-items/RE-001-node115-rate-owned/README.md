# RE-001 #3929 · Second risk-free rate element writer

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9cff7675d4 and the [first stream packet](../RE-001-node115-stream-latest/).
All addresses below are ELF VAs. This comparison covers the blank
S3 row [0x5a02200,0x5a02453). Does the second arm of the collection
writer emit the same time and f64 pair?

## Evidence

The risk_free_rate load at 0x4d7d921 precedes the call at 0x4d7d944
to 0x5a03320. That function loads v at 0x5a03397 and calls 0x52888f0
at 0x5a0348f. The collection has distinct element calls at 0x5288c9a
and 0x5288e33. The first reaches the previously compared 0x5a02460.
The second reaches this packet's writer.

At 0x5a02215 the byte at serializer offset +27 selects between
0x82 and 0x92 (two-entry map or two-item array). Named mode emits
t and v at 0x5a0226c and 0x5a022d3. 0x5a02241 addresses +8 and
0x5a02295 calls the Time newtype helper. 0x5a022a1 reads the first
eight bytes before the optional v key. The 0xcb marker at 0x5a02307
and byte swap at 0x5a0231f identify a big-endian MessagePack f64.
The owned Vec sink and borrowed sink assignment follows the two
reproduced serializer specializations. Original names remain inferred.

## Implementation and comparison

[replies.rs](replies.rs) keeps both monomorphizations and a dynamic
newtype name. The first probe with a separate outlined time wrapper
matched the root but emitted 183 bytes for its 172-byte helper.
Directly deriving Time with the scratch rmp-serde newtype method
outlined produced a matching helper, initially with a 577-byte root.
The generic TimeValue and both roots reproduce the two complete FDEs.
The inline hint in [build.sh](build.sh) probes optimization only.

* 0x5a02200 has 559/595 bytes raw equal, 559/559 outside nine
  four-byte RELA fields, 14 equal relative CFI rows and no LSDA.
  Only this [unlinked object body](objects.bin) receives credit.
* 0x5a02460 is a control with 284/320 raw and 284/284 outside
  nine fields, 13 CFI rows and no LSDA. Both 172-byte helpers
  (0x52f9680 and 0x52fd6d0) match all 160 fixed bytes each. Their
  first collect_str calls resolve to different destinations, 0x5307170
  and 0x5307510. Both then reference 0x5307050 and expected tuple
  at 0x9205d5. No added helper or control credit.

[check.py](check.py) adapts the first stream packet. Two builds agree
on the complete root bytes and [records](records.json) after excluding
compiler name disambiguators dependent on scratch paths. It verifies
all destinations and rejects 917 low-bit flips and truncation controls
across the two roots. Remaining gaps include the downstream formatting
and reserve implementations, their data and exception metadata, and
final placement. No gate change. Next trace the tuple paths at
0x5288c15 and 0x5288d94 back to the iterator variants.

## Reproduce

From the repository root on Linux AMD64 with rustc 1.95.0, Python
3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42. Locked
RE-006 TWAP dependencies, scratch rmp-serde 1.3.0, offline ThinLTO.
Only static reads of the target. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-node115-rate-owned
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/n64a work/n64b; do
  python3 "$p"/check.py --check "$out" > "$out.log"
  diff -u "$p"/offline.log "$out.log"
done
objdump -d -Mintel --start-address=0x5a02200 --stop-address=0x5a02453 artifacts/node/115/hl-node
```
