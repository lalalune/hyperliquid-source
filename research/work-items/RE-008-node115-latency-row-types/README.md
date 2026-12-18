# RE-008 #3926 · Can the latency row distinguish a floating value from a word?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Addresses below are ELF VAs with exclusive ends.
This is a static comparison of the foundation row used by the consensus
latency collector and three shared dependency bodies. No gate or registry
change. The two matching windows were already counted.

## Evidence

**Changing the value to u64 reproduces the entire sequence writer.**
The distinction is in the out-of-line value serializer. The earlier
[sequence comparison](../RE-002-i3929-json-collect-seq-p10/README.md)
used a one-word stand-in. [latency.rs](latency.rs) instead specializes
the ordered map with a 20-byte peer and a wrapper over f64. The same
wrapper over u64 is a negative control. Both builds emit identical
unplaced row, sequence and key bodies.

* The [clocked writer](../RE-008-node115-clocked-consensus-records/README.md)
  calls 0x50e89d0 at 0x4e3e121. Its row constructs an iterator and
  calls 0x5057fe0 at 0x50e8b2a. The row's outer timestamp and sink
  edges are 0x4fcd860 and 0x14c37f0.
* For the two-span form, 0x50580b1 and 0x50580ba select a 32-byte
  stride and value offset 24. The first and subsequent pair paths
  supply widths 42 and 20 to 0x4e1c250 at 0x505819a and 0x50582dc.
  The two value calls at 0x50581cd and 0x5058310 reach **0x56187a0**.
* At 0x56187ae the value load goes to XMM0. Clearing the sign bit
  and testing against 0x7ff0000000000000 splits finite values from
  infinities and NaNs. The latter path stores null at 0x56187e7 when
  capacity suffices. Finite values use slot 0x64e13d0 → 0x5d0e4c0.
  This is the serializer boundary. See the
  [projection evidence](../RE-008-node115-latency-ema-projection/collector-line/README.md)
  for filtering before the write.

## Whole-function results

| FDE | Rust / target bytes | Raw equal | Equal after placement |
| --- | ---: | ---: | ---: |
| Row 0x50e89d0–0x50e8cf3 | 819 / 803 | unequal extent | unequal extent |
| Sequence 0x5057fe0–0x5058501 | 1313 / 1313 | 1260 | 1313 |
| Key 0x4e1c250–0x4e1c354 | 260 / 260 | 237 | 260 |
| Value 0x56187a0–0x5618886 | 230 / 230 | 206 | 218 |

[check.py](check.py) pairs full .text FDEs with complete Rust STT_FUNC
sections. It checks all 14, 17, 7 and 4 four-byte RELA operands respectively,
including instruction sites, endpoint roles, PC32, PLT32 or GOTPCREL kind
and addend −4. Placement uses endpoint minus field VA minus four. The
two matching helpers have 1,477/1,477 fixed bytes equal. The 12 differing
value bytes are exactly one independent load of the vector reference
scheduled after the float load and bit copy. The two read chains use
distinct registers and do not change flags. Integer serialization produces
436 bytes. The value FDE has a separate
[placed comparison](../RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115/README.md).
The key helper uses 0x64e4d08 → 0x2eabb50 with a zero flag and an empty
input literal at 0x918564. The local hex implementation is a stand-in
for the equal-width, fixed-size case used here.

## Iterator difference

The 16-byte length difference is confined to row +0x9b..+0x150
versus object +0x9b..+0x160, ending before the two argument LEAs.
All other instructions correspond after placement and branch adjustment.
The verifier propagates expressions across this call-free region only.
It visits every decoded instruction and checks all five terminal paths.
A, B, C, D denote input words at row offsets 16, 24, 32, 40. NEG overflow
selects the tree at A = 2^63. Assume valid Rust layouts and capacity bounds.

* In tree mode B is the root, C the height and D the count. Both builds
  emit the same nine words. Each cursor has the non-null tag, zero, B
  and C. The final count is D with a root and zero without one.
* Otherwise A is capacity, B the allocation, C the head and D the length.
  Both write tag 2 and four endpoints. For an empty ring all four equal B.
  Otherwise let h be C reduced by A once if needed, and room = A − h.
  In units of 32 bytes from B, the spans are [h,h+D) and [0,0) when
  D ≤ room, including exact fill. For D > room they are [h,A) and
  [0,D−room). The target writes four additional words while the object
  leaves the slots untouched. These words are copied at sequence entry.
  The tag test at 0x505801f selects span lengths from words 1 through 4
  and bypasses the tree count at 0x5058047. The repeated tag check at
  0x5058070 skips the tree call for the ring. No equality of padding
  or inactive storage is claimed.

[offline.log](offline.log) contains original bytes, hashes, operand
records, symbolic outputs and the row LSDA comparison. Landing pads
correspond for all calls. Raw unwind bytes differ. The tree calls resolve
to 0x51345d0 in #115. The probe uses a five-byte adapter to the standard
iterator, so the tree implementation is not closed by this build.
Allocator, reserve, hex conversion, finite formatting, timestamp and
sink internals and whole unwind coverage remain separate. No execution
or full behavioral equivalence is claimed.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, LLVM 22.1.2,
Python 3.12, pyelftools 0.33, Capstone 5.0.7 and locked offline Cargo inputs.
[build.sh](build.sh) adapts the MIT RPC counter probe, RE-012 tuple lock,
clocked map and RE-002 pair serializer. It keeps collect_seq and collect_str
out of line in temporary copies and includes a second key width. Two node
builds and links share dependencies and use eight node codegen units, O3,
PIE, overflow checks and ThinLTO. Build products stay in work/.

```sh
p=research/work-items/RE-008-node115-latency-row-types
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/latency.rs"
bash "$p/build.sh" >work/latency-row-replay.log
cmp "$p/offline.log" work/latency-row-replay.log
```

The replay rejects one low-bit flip per byte and both one-byte extent
changes for the matching bodies, plus mutations to the tag, stride,
branch, helper edges and float classification and null encoding.
Next, what compilation boundary coalesces the ring and tree cursor
stores into the single shared store block at 0x50e8aef?
