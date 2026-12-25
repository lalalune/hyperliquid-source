# RE-002 · Missing Exchange advt tracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
`artifacts/node/115/hl-node`. Addresses are ELF VAs, ends exclusive.

## Evidence and implementation

Both Exchange sequence visitors reach the same default through a call
at +0x30a2 (`0x18623d2` and `0x2fe9752`) via GOT slot `0x64e27c8`.
The ELF RELATIVE entry points to `0x3c31160..0x3c3122c`.
The earlier [map reader](../RE-017-node115-replay-delay-checkpoint-read/)
independently ties this slot to absent field 57 and a zero delay.
The [absence study](../RE-012-i11358-state-file-absent-fields/)
distinguishes this from a missing field inside a supplied tracker.

The old state harness labels its defaults as placeholders. The following
observations constrain this particular one.

* The constructor sets up a 32-byte empty map before attempting to
  allocate two bytes. It stores the little-endian word 0x7461 ("at"),
  with capacity and length both 2. The prior name "advt" takes four.
* The aligned 16-byte load resolves to `0x4513b0`. The bits there are
  those of doubles 0.5 and 0.99, copied to +0x38 and +0x40 in order.
  The existing type interprets these positions as the HardQuorum pair.
  The harness previously chose 2/3 and zero.
* The zero store covers +0x80..+0x90, including the duration at +0x88.
  The old harness instead used 10 seconds.

[default.py](default.py) reuses the existing VoteTracker constructor
and Duration default on a private source copy. The observed constants
establish a stored value. Their policy meaning outside this constructor
is open. No runtime behavior is claimed.

## Results and limits

Both 15,510-byte callers retain the same object bytes as the
[visitor experiment](../RE-002-node115-serde-exchange-byte-visitor/).
Their previously measured 24-byte difference remains. The constructor
changes from 172 to 204 bytes, matching the full FDE extent. The unwind
program matches, with location and personality fields checked separately
as in the reused verifier, and all 28 LSDA bytes agree.

**Constructor equality remains false.** In [records.json](records.json)
141/204 raw bytes agree and 141/180 outside six compiler fields agree.
After assigning the target-specific addresses, 43 bytes still differ.
The entire difference lies in +54..+101. The candidate copies the empty
map before writing the name and pair. The native code writes the name
and pair first. The literal displacement begins at +93 in the source
and +76 in the target. The comparison does not shift that field or
mask extra bytes. The separate read/write test checks the exact nine
moves, their widths, register data flow, and effects at the six
destination offsets. It rejects three changed-byte fixtures.

The unwind cleanup is the typed L1Map destructor at `0x36d9560`,
already covered in the catalogue. It matches 208/236 raw bytes,
204/204 nonfield bytes and 236/236 after eight target-specific
placements. Both GOT contents and the unwind import are checked.
The direct BTreeMap and row cleanup destinations are empirical
bindings. This does not prove their transitive semantics or full
image placement. Eight omitted-field controls fail. No registration
is requested. [bodies.bin](bodies.bin) holds the compiler outputs in
order, corrected constructor, old constructor, cleanup.

## Offline replay

Start with the typed [visitor](../RE-002-node115-serde-exchange-byte-visitor/)
and [diagnostic](../RE-002-node115-serde-exchange-expected/) builds,
using Rust 1.95.0, the pinned local sources and Capstone 5.0.7.
Two fresh output directories gave identical [logs](offline.log) and
records. All inspection of captured files was static.

```sh
v=research/work-items/RE-002-node115-serde-exchange-byte-visitor
e=research/work-items/RE-002-node115-serde-exchange-expected
a=research/work-items/RE-002-node115-serde-exchange-advt
(cd "$a" && sha256sum -c MANIFEST.sha256)
bash "$v/build.sh" work/visitor
python3 -B "$v/rebuild.py" work/visitor
bash "$e/build.sh" work/visitor work/expected
python3 -B "$e/rebuild.py" work/visitor work/expected
bash "$a/build.sh" work/visitor work/expected work/advt
python3 -B "$a/rebuild.py" work/expected work/advt
```
