# RE-006 #3915 · BookUserState MessagePack conversion wrappers

Orderbook. Linux x86-64 artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static, MIT. Reference 16a103c42a. No gate change.

## Evidence

The [original row decoder](../RE-008-alt-book-user-state-decoders/) left
the 84-byte wrapper open. The derived Deserialize body inlined From and
grew to 715 bytes. Keep From out of line in a scratch copy of that locked
harness. Default relocation produces 85 bytes, with a GOTPCREL operand
at +70 decimal. Static relocation produces a direct second call. This
is a probe choice and does not establish a whole-node compiler flag.

| Tuple reader | Wrapper FDE (ELF VA, exclusive end) | Market | Other visitor | Reader | From |
|---|---|---|---|---|---|
| 1925700 | 23fade0..23fae34 | spot | 27afd10 | 194c500 | 2399cf0 |
| 191f8e0 | 23faf80..23fafd4 | perp | 278fee0 | 1a31200 | 2399bb0 |
| 30cfe00 | 38d03a0..38d03f4 | spot | 372a070 | 31a8300 | 3877250 |
| 32823e0 | 38d0540..38d0594 | perp | 3734590 | 3157750 | 3877390 |

The 3,667-byte tuple readers call these wrappers at +0x514. To select
the two destinations independently of the wrapper displacements, follow
the reader's cleanup calls at +0xa9f and +0xc0b. The 204-byte destructor
calls an untriggered-order drop at +0xb9. Exactly one of the six known
UserStateSerde readers reaches it via its U map at +0x3f8 and that map's
+0x1a2. Check three more shared cleanup targets, including a tail jump
at +0x42. Use the [market paths](../RE-006-book-user-state-194c500/)
to find another 1,434-byte visitor calling that reader at +0x194 and
the converter at +0x1e0. The converter also drops the same key set.

The wrapper reserves 120 bytes on the stack. The branch at +0x1b goes
to +0x3e on no overflow and passes the stack value to From. The other
path writes the high-bit sentinel and copies two 16-byte blocks. This
fits conversion on success and error propagation on failure.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, Capstone,
pyelftools and rustc 1.95.0 (59807616e). Use fresh directories. build.sh
runs offline locked release ThinLTO with overflow checking, 16 CGUs,
v0 symbol mangling, static relocation, saved objects and four jobs.
Both final links lack the external _rjem_* symbols. No executable runs.

```sh
p=research/work-items/RE-006-book-wrapper-23fade0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" d
bash "$p/build.sh" e
python3 -B "$p/wrapper.py" d e > work/i88/wrapper.out
cmp work/i88/wrapper.out "$p/offline.log"
sed 's/-C relocation-model=static //' "$p/build.sh" >work/i88/default.sh
bash work/i88/default.sh a
python3 -B -m unittest tests.test_alt_state_decoders_115.BookUserStateDecoders
```

Use wrapper.py d e --write --register to recreate both blobs and JSON
records with the existing orderbook registrar. Then make catalogue and
make verify catalogue-check.

## Comparison and limits

One 84-byte raw.bin, four distinct placements in bodies.bin. Both
builds agree on both specializations and their symbol references.
records.json gives the two PLT32 fields per instance (+19 and +69
decimal). Apply S - 4 - P. Of 336 bytes, 304 agree raw and all 336
after placement. No residual masks. The zR CIE and complete CFI agree
after placement of the CIE distance and initial location, with zero
padding change and no LSDA. offline.log includes the raw and placed
frame bytes. Reject 16 body flips, eight wrong lengths, 12 swapped
placements and mutations of the frame fields.

The static probe's 401-byte From differs in extent from all four
317-byte converters. No credit for those bodies, callers, drop helpers,
data, unwind sections, global linkage or runtime behavior. Next check
how the [matched converter](../RE-001-node115-residual-book-return/)
retains its out-of-line drop and collection calls in the reader build.
