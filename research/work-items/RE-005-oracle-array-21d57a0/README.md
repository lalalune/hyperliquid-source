# RE-005 #3912 · Two optional oracle prices in buffered Action readers

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses and half-open ranges. Source reference d99a5fc8e4
and the [typed cleanup build](../RE-005-action-box-helpers-21dbcc0/).
Does the buffered SetGlobalOracleKindMap newtype read a tuple or an array?

## Evidence

The error path distinguishes the two even when they accept the same
two-element input. Three RIP-relative references per visitor select
the zero-sized Expected object at 0x64277c8. Its relocated method
pointer at +24 reaches 0x26a1640. This 25-byte formatter loads 20 bytes
at 0x5f3c7f, **an array of length 2**. The object formatter from the
tuple control loads **a tuple of size 2**, length 17. The fourth
reference selects 0x642c100 with size and alignment 8. Its formatter
at 0x5c4ef80 uses the singular and plural sequence-length messages
at 0x945114 and 0x43b2a5. Both compiled formatters and both table
headers agree with the corresponding node records. The replay checks
the data relocations to Expected::fmt in the compiler objects and the
method pointers in the node.

| Outer caller | Call site | Adapter | Visitor extent | FDE |
|---|---|---|---|---|
| 0x2685030 | 0x268519f | 0x2125e30 | 0x21d57a0..0x21d5a77 | 0x10dba04 |
| 0x2682720 | 0x268288d | 0x21264e0 | 0x21d5a80..0x21d5ea4 | 0x10dba58 |

Each outer call immediately follows a load of the 22-byte name at
0x5f178d. Both 112-byte adapters call their corresponding visitor
through displacement fields +44 and +70. The object symbols on those
edges select the two Rust visitor bodies. The outer callers and
support functions outside the lane serve only as xrefs and controls.

Both visitors call the same option reader for each element. JSON
uses 0x2009c20 and MessagePack uses 0x200cd60. Each visitor has
three invalid-length calls, one invalid-type call and two array
cleanup calls to 0x21d6d70. The iterator drop is 0x282a5e0 in both.
[The log](offline.log) gives every operand offset, kind and destination.
The [census](census.json) retains the object symbols, unplaced
[bytes](bodies.bin) by offset, target hashes, comparison records and
the two visitors’ CIE, CFI and LSDA bytes.

## Implementation and comparison

[Independent Rust](driver.rs) instantiates serde's ContentDeserializer
with the two error types. The newtype holds an array of two optional
Unvalidated<DecimalString> values. A separate ScalarUpdates reader
keeps the same optional price type live in another context. The wrapper
choice is a model. These paths establish the length, optional reads and
error text but cannot uniquely recover all wrappers or the original
crate graph. The shared decoder's tuple definition remains unchanged
because its other build settings and registrations require separate
validation.

| Error type | Raw equal | Equal outside fields | RELA | LSDA bytes | Tuple control length |
|---|---:|---:|---:|---:|---:|
| JSON | 659/727 | 647/647 | 20 | 72 | 752 |
| MessagePack | 989/1060 | 980/980 | 20 | 76 | 1058 |

Both clean builds agree. Both complete visitor FDEs have equal CIE,
CFI and LSDA. Each masks only four PC32 table references, thirteen
PLT32 calls and three GOTPCREL calls, all four bytes with addend −4.
No other normalization. The test rejects truncation and a fixed-byte
flip. Exchanging the option destination passes masking but fails the
actual call check. Both tuple builds miss the full extents. Earlier
single-wrapper probes with the tuple also produced option helpers of
415 and 403 bytes versus 257 and 248.

Seventeen supporting bodies match outside their relocation fields.
They include the two adapters, both formatters, eight distinct direct
helpers and five nested functions. No additional window credit for them.

The replay follows the option calls through the object symbols and
checks the corresponding node displacements. JSON goes from 0x2009c20
through 0x211eb80 to 0x200df20. MessagePack goes from 0x200cd60 through
0x2121af0 and 0x2121060 to 0x200e0c0. The two 271-byte adapters have
identical fixed bytes, so the incoming and outgoing calls distinguish
their positions. The last reader now reproduces all 248 fixed bytes in
the 296-byte extent. The driver also retains standalone String readers
for both error types. Omitting them in the isolated build leaves the
visitors intact but changes the first nested adapters to 270 and 358
bytes versus 344 and 271. The census retains both misses.

Other helper operands, helper unwind records, allocator and panic
internals, the unwind stub and final link layout remain open. No gate
change. Next check the two outer sequence readers with the array model.

## Reproduce

Linux x86-64, Python 3, Capstone 5.0.7, pyelftools 0.33, Rust 1.95.0.
Run at repository root. The build uses the existing RE-010 decoder
harness and Cargo.lock, serde 1.0.229, serde_json 1.0.154, rmp-serde
1.3.0, offline locked dependencies and ThinLTO with 16 codegen units,
opt-level 3 and overflow checks. Static comparison only. Neither
the probe nor the captured node runs.

```sh
p=research/work-items/RE-005-oracle-array-21d57a0
for i in c d; do bash "$p/build.sh" work/array84$i; done
python3 -B "$p/census.py" --builds work/array84c work/array84d | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Initial capture adds --write to the paired comparison. Registration
uses `python3 -B "$p/register.py"` and `make catalogue`. Only the two
visitor records enter fp-action-wire.
