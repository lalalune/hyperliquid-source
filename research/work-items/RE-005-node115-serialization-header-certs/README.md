# RE-005 #3929 · Certificate paths in both header builds

Serialization, node #115 Linux x86-64. Sole target artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 06cbccf087. Static compilation and ELF comparison only.
No component gate or registry change.

## Question and observations

Can the [vector probe](../RE-005-node115-serialization-header-vectors/)
retain all 23 comparisons while also matching the certificate calls and
their nested readers? Each row below gives ELF virtual addresses of the
header calls and their destinations. An asterisk indicates an unmatched
callee body in this build. The call operand itself is checked in every case.

| Call | 0x2cdc130 | 0x59d5ea0 |
| --- | --- | --- |
| QC | 0x2cdc26a → 0x2e3c2e0* | 0x59d5fb7 → 0x5968d20 |
| Timeout | 0x2cdc370 → 0x2e3c6c0 | 0x59d60ec → 0x5968f10* |
| Optional QC | 0x2cdc513 → 0x232b370 | 0x59d6275 → 0x4e05180 |
| Timeout drop | 0x2cdc55c and 0x2cdc78f → 0x2c98b20 | 0x59d62be and 0x59d64d4 → 0x59532f0* |

Both 354-byte optional readers call their respective QC via field +119.
Fields +220 and +249 select identical type-name bytes at 0x5eb1f5 and
0x917451 and the same 16-byte range at 0x451270. The upper QC reads
five words through 0x5821250 and a fixed array through 0x5821430.
Those exact object symbols are also reached from the hash vector and
callback. Field +376 reaches 0x4de6470.

The lower timeout places 0x2935960 in rdx at 0x2e3c7d9 before calling
0x232c8a0 at 0x2e3c7e8. The callback calls the 20-byte reader 0x2cd7d20,
the same word reader 0x2cd7ac0 as both lower vectors, and 0x2cd7830.
Both limb calls in the last function bind to 0x2cd7d90. The vector
calls r14, uses a 104-byte stride, and calls grow_one through slot
0x64e4ff8. That slot resolves to 0x5962930. Its field +54 and the
hash grower's field +54 reach 0x5963650. The two compiled finish_grow
symbols have equal bodies and references. Both frames are verified
against this one target. Only the fork copy ends its object.

The same timeout selects insertion sort at 0x26ca5e0 for 2 through 20
rows, otherwise using the long sort from 21 rows via 0x64e88e0. It
deduplicates at 0x2319ad0. At most 64 retained rows use the deque
branch with shrink at 0x24d9a40 and its cleanup guard at 0x2489d40.
Above 64 the branch calls 0x23a49e0. The sort loads memcmp into rbp
through 0x64dfb50. The replay checks that dynamic import along with
memmove and memcpy. It also follows the QC and timed vote cleanups
at 0x2df8ec0 and 0x2c8ed50. The inferred Rust names and private
layouts remain hypotheses.

## Implementation and controls

[certs.py](certs.py) uses the prior builder in a private module, retaining
the pinned library builds and compiler options. For the lower build it
adds inline hints to both from_vec methods and reuses decode_vec_with
for the timed rows. [row.rs](row.rs) adapts the
[address and signature experiment](../RE-005-node115-serialization-addr20-signature-decode/)
to a tuple with nested time and signature fields. It calls the existing
RawSignature decoder and reconstructs the first limb array elementwise.
[timed.rs](timed.rs) gives support a second push site and three reserve
operations to exercise the allocator with different alignments.
No signature operation is performed.

The original vector probe emitted 902 bytes for the lower timeout.
The inline hint gives 1,183. A separate push alone yielded a 693-byte
timed vector with different limit handling and a 38-byte grower.
Using the shared vector method and reserve sites gives 693 and 100
with all fixed bytes equal. Removing one address wrapper in the new
build preserves timeout text but produces a 367-byte callback instead
of 375. The replay retains this control. For each qualified window it
rejects single-byte mutations at every position, a shortened source,
changed FDE range, CFA and any LSDA. It also checks signed destinations
inside each masked operand.

For both builds the decoder implementation is included at the observed
path z_forks/bincode-fork/src/de/decoder.rs with the subtraction at
93:13. These are probe inputs. Both hash vectors and the timed vector
now reference matching Location contents, including the file pointer
resolution to 0x434850. This tests the data relation without establishing
original source layout. The upper probe retains the internal rustc_nounwind
experiment on three cold functions. It gives no production unwind guarantee.

## Evidence and reproduction

[offline.log](offline.log) gives start, exclusive end, raw equal, size,
fixed equal and field count. [records.json](records.json) includes complete
unplaced bodies, target hashes, FDE addresses, unwind programs, raw
differences, references, the second finish_grow frame and failed candidates.
All 39 distinct extents pass the FDE and header-index checks, with 31
compiler body hashes, six raw-equal and 33 relocation-qualified bodies.
Of 15,151 bytes, 14,503 agree raw and all 14,439 outside 178 four-byte
PC32, GOTPCREL and PLT32 operands agree. Each field is zero before
placement with addend -4. The 16 additional extents comprise 5,939 bytes,
5,695 raw equal and 5,675 fixed. No additional registry credit is claimed.
All 1,401 linked CFA and 269 LSDA bytes agree under the prior CIE
personality-slot and terminal padding checks.

From the checkout root on Linux x86-64 with Python 3.12, Capstone 5,
rustc +1.95.0 (59807616e), locked offline chrono and tikv-jemallocator
inputs from the vector packet, run the following. The comparison repeats
both positive ThinLTO builds and the wrapper control in fresh directories.
Initial capture used --write. No linked probe or captured binary runs.

~~~sh
p=research/work-items/RE-005-node115-serialization-header-certs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/certs.py" >work/header-certs.log
cmp "$p/offline.log" work/header-certs.log
python3 -m pytest -q tests/test_serialization_{datetime_decode,upstream_seq_varint,timeout_inline_votes,i3929_vec_decode,qc_inline_votes,qc_outlined_votes}_115.py
~~~

## Remaining gaps

Eight additional candidate callees fail. Six differ in extent, including
the 543 versus 540 limb reader. The 938-byte iterator at 0x2448aa0 and
849-byte tree destructor at 0x247e180 differ in 766 and 14 fixed bytes.
These measurements concern this build only. Prior isolated matches stay
separate. Allocator internals, long sort, imports, panic and unwind
implementations and final ELF placement remain open. No vtable reference
was identified in the added windows. Next test whether a concrete
configuration for the collector can retain the row, scalar and refund
paths while reproducing the lower 540-byte specialization.
