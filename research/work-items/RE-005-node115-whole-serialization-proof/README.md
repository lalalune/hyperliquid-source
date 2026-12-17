# RE-005 #3907 · Node #115 batch encoder and nine-way writer

Linux x86-64, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Static offline analysis.
Change type is non-UI. This packet adds one serialization candidate for coordinator review.
All work is local to this packet and ignored work/. No gate change.

## Registration evidence

**0x581d360..0x581dc24** is the 2,244-byte second-pass writer for the same
0x178-stride elements measured by the registered 0x581dc30. The foundation
wrapper 0x4e45e70 calls 0x5823210 at +0x93 and +0x135. That FDE reads the
pointer and length at +8 and +16, calls 0x5822b90 then loops over 0x581dc30,
allocates from the resulting size, calls 0x5822910 and loops over 0x581d360.
Both loops test result tag 8. The two item functions share the same niche
selector. Each of the nine signed table entries at 0x935b00 leads to a
dword argument for 0x58220e0 equal to the immediate byte stored in the
corresponding fast path at table 0x935adc. The replay checks instruction
boundaries, all 18 arms and both parent calls. FDE 0xf9bf64 gives the writer
extent independently of the tables.

The reconstruction specializes the MIT Body9 size model from
RE-005-node115-serialization-forward-frame-encoders with its VecEnc writer.
Variant 6 calls the signature helper at 0x581d7f4, passes element+0x50 to
0x5b5b360 at 0x581d812 and copies a trailing 20 bytes at element+0x88.
derive.py models this as an eight-byte enum prefix, PairRec with a 72-byte
signature and 56-byte opaque tail, then an address-sized byte array.
PairRec and Body9 layout checks compile with the model. The original size
model inlines the tail fields. Direct writer substitution gave 2,357 bytes,
splitting the tail gave 2,192 and inlining fixed array writes gave 2,244.
Names, tail type and semantic interpretation of the 20 bytes are inferences.
Helper stubs preserve compiler call boundaries. Their internals receive no credit.

[writer.bin](writer.bin) is the **unplaced Rust object section**. It differs
at 92 bytes. The 31 four-byte relocation fields cover 124 bytes, leaving
2,120 equal non-relocation bytes. [offline.log](offline.log) gives every
offset/type/VA in hex. verify.py binds symbols to observed target addresses
and applies S+A-P for PC32 (2), PLT32 (4) and GOTPCREL (9, slot address).
All 2,244 placed bytes agree. It checks all direct helper FDE starts,
the memcpy GLOB_DAT binding, all nine compiler PC32 table relocations
(36 bytes) and the 72-byte FDE length, range, augmentation and CFI bytes.
CIE backreference and initial PC are checked on target and excluded from
the CFI comparison. This is relocation-qualified evidence with target-derived
placements. Independent linker layout, CIE identity, helper equivalence and
transitive vtable/data closure remain open. No target bytes enter compilation.

## Scope and negative results

The mapped inventory marked 0x5823210 and 0x58235d0 by adjacency alone.
Callers, integer primitives, table data, cleanup edges and compiler output now
support both as serialization wrappers. The second foundation caller at
0x4e454e0 passes its inner reference to 0x58235d0 twice on alternative paths.
The wrapper allocates three bytes, writes input byte zero, selects dword 1
or 0 by byte one, invokes 0x5821f30 and appends zero on success. With cursor
1 and capacity 3, either dword takes the below-251 single-byte path.
The Rust Cell models a flag read before allocation. The reserve instantiation
keeps general element layouts visible to ThinLTO. The batch item in wire.rs
is an opaque call boundary. The separately compiled Body9 is compared directly.

Both Rust wrappers reproduce all direct branch targets by instruction index
and the protected calls and landing pads by index. Batch is 629 vs 621 bytes
(stack 0xa8 vs 0x88), so no byte comparison credit. Header is 372 bytes with
equal CFI program and LSDA. After placing ten fields, offsets 0xe5..0xf8
still differ in error store order and register use. Neither is registerable.
The index locates records only. The verifier parses target PC-relative
FDE fields and decodes the relevant code with Capstone.

At base, 202 of the 209 serialization rows in the mapped packet have a
same-extent catalogue window (159 raw equal, 43 qualified only). The
catalogue component summary separately reports 175 windows. This join uses
the individual windows across source kinds. The seven listed gaps in the log
include the two wrappers. The new writer is outside that mapped set and
absent from the catalogue. Its outgoing direct calls reach serialization,
consensus and foundation. These facts preclude treating the mapped count
as a complete denominator. Further attribution and comparison remain open.

## Replay and tests

From repository root with the authenticated artifact, work/index/node-115-fde.tsv,
the pinned Cargo inputs cached offline, rustc 1.95.0, Capstone and pyelftools.
The build uses two Cargo jobs and reuses the MIT bincode_fork.rs from
RE-005-i3929-serialization-encode-to-vec-and-u8x20 for the wrappers.
Only compiler objects are inspected. The captured node is never executed.

```sh
p=research/work-items/RE-005-node115-whole-serialization-proof
bash "$p/rebuild.sh" > work/whole-serialization-replay.log
diff -u "$p/offline.log" work/whole-serialization-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The final catalogue lines are informational and can change after integration.
Six in-memory mutations after digest verification cover a table entry, tag
constant, caller displacement, cursor store, placed helper displacement
and helper call opcode. The verifier must reject all six. Baseline make
doctor and make verify passed after retrying a timed-out packet check.
