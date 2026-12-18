# RE-007 #3916 · Oracle mark clamp at 0x38ba5d0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b3cb0dcbab. When does the oracle change a mark, and when does
the change produce an alert? One complete FDE compared, unmatched.
No aligned credit or gate change.

## Observations

All coordinates are ELF VAs. Offsets below are relative to 0x38ba5d0.
The complete FDE [0x38ba5d0,0x38bb164) is reached through RELATIVE slot
0x64e80a0 at 0x2d1a109 and 0x5181b98, in the same two callers as the
[oracle batch](../RE-007-risk-oracle-batch/). The existing
[location packet](../RE-001-node115-loc-edge-38bb0ed/) identifies the
final alert edge. The format string at 0x43f2dc names the mark, clamped
mark, external perp price and optional maximum in that order.
[offline.log](offline.log) preserves both full instruction listings,
all 49 target references, caller slices and unwind comparisons.

* The input in r8 selects a 32-byte ring entry or a tree walk through
  0x3905a40. The tree loads an eight-byte key and a 24-byte value.
  At +0x250 the key for downstream calls gets the tag bytes 01 01.
  The map at +304 on the receiver uses the full key. A hit branches
  to +0x6a0, which calls 0x3ce7650 on the +368 map and continues.
  A miss reduces the index modulo 10,000, skips absent 96-byte rows
  and looks up the full key in a second map at +336.
* A second-map hit takes the unsigned minimum of the mark at row +32
  and the mapped limit (+0x65a..+0x669). This path bypasses the floor
  of one. A miss reads the external price at row +64. Only the lower
  calculation caps the margin at 0.9 (+0x463). The upper calculation
  reloads the original margin at +0x530. The two products use 1 minus
  and 1 plus their respective margins. Each calls 0x63efe40 through
  0x64e1890. The helper applies a signed 0x3fdfffffffffffff bias
  before masking the fractional bits. The probe models this as round.
* Each rounded result is floored at zero, checked for finiteness and
  bounded at 2^64 before saturating conversion. The lower and upper
  results use the same 2^63 subtraction and predecessor-of-2^64 test.
  At +0x5d3..+0x5ed the unsigned selection is
  `min(max(mark, lower, 1), max(upper, 1))`. An unchanged mark follows
  the same 0x3ce7650 path as an excluded index.
* On change, 0x3cc68e0 supplies an optional byte at +33. Missing or
  sentinel 2 uses receiver +138. The 0x3cc83c0 and 0x3f15c10 calls
  yield storage with a threshold at +0, a 12-byte start at +8
  initialized when its first word is zero, and a 12-byte latest time
  at +20. After 0x162a290 the code adjusts negative seconds with
  positive nanoseconds, divides the signed remainder by 1e9, adds
  seconds and selects a nonnegative duration.
* A disabled byte skips the write. For enabled changes, duration at
  or below the threshold still permits the write. Mode 2 with full
  index 125 or 135 also skips the report while permitting the write.
  The report path checks the metadata index and quotient, reads the
  exponent byte at +29 and divides by a power of ten indexed by
  6 minus that byte. The two failure locations are perp_meta.rs
  lines 163 and 287. The printed asset is the index below 10,000,
  index plus 100,000 through 99,899,999 and u32::MAX above that.
* The report appends one String. Only this route folds the inverted
  input flag or the signed strict comparison with 10,000,000,000,000
  into the accumulated alert bit (+0x7dc, +0xa38, +0xa72).
  The write rechecks the mark and updates +32 and the 12 bytes at
  +48. After consuming the input, the bit gates a single code 8 call
  at +0xb29 with oracle.rs line 272 column 55.

## Implementation and limits

[batch.rs](batch.rs) is an independent Rust probe using the MIT oracle
batch's layout ideas. Names, units of the signed input, timer semantics
and helper signatures are inferred. The external declarations leave the
map operations, duration calculation and alert implementation unresolved.
Test doubles supply a single timer and synthetic inputs. No node code
executes. These tests exercise the model only.

Two builds agree on the 2,915-byte symbol, 583 instructions, 72 internal
branches and 49 RELAs. The target has 2,964 bytes, 599 instructions and
78 internal branches. No padding, truncation, masking or aligned score
for this function. The compiler emits two clear calls and shares the
decimal lookup. The target shares the clear call and repeats decimal
loads. Its local helper calls also differ from external object references.
CIE and personality agree. CFA, LSDA, sites and extent differ.

The verifier compares 21 constant references including the format and
seven scales. Of four helper controls, deque search 0x45547e0 matches
289/289 raw. The optional formatter 0x39158e0 matches 310/344 raw and
the iterator cleanup 0x38ede80 matches 83/90 raw. Both agree outside
their actual relocation fields. The 938-byte iterator at 0x3905a40 has
769 differences outside relocations. None is registered again.
[records.json](records.json) preserves offsets, branches, helpers and
object relocations. The 49 operand and 39 route mutations are rejected.
Helper linkage, remaining data, trait implementations and whole-component
identity stay open. Next recover the +368 entry operations and test the
two timer paths against the full target call graph.

## Reproduce

From the repository root on Linux x86-64 with the pinned compiler,
Python, Capstone and pyelftools versions printed in offline.log.
[run.sh](run.sh) uses the locked spot-keyed-refresh allocator dependency,
ThinLTO and a no-op linker for the static object comparison. The six
Rust tests link separately and cover layout, zero cap, asymmetric bands,
rounding, nonfinite inputs, time and asset boundaries, invalid decimal
exponent, report suppression, strict alert threshold and writes.

```sh
p=research/work-items/RE-007-risk-oracle-clamp
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/clamp.log
cmp work/clamp.log "$p/offline.log"
python3 -B "$p/register.py"
make verify catalogue-check
```

Use `--write` on run.sh to regenerate batch.bin and records.json.
