# RE-009 #3910 · Bytes dispatch in EVM Storage

**Two decoder calls have a single destination and a third has two candidates.**
The six encoder calls have narrower answers for specified input objects. Their
incoming objects still have open provenance. This packet revisits nine entries
in [the Storage integration](../RE-009-i3910-storage-integration/sites.tsv)
using only the Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are link-time virtual addresses. The procedure is static. It adds
no matched bytes, masks, registry records or runtime observations.

| Call | Condition at the call | Receiver table | Drop address |
| --- | --- | --- | --- |
| `0x39165dc` | Length zero, ordinary cleanup | `0x6403fc0` | `0x161bce0` |
| `0x391682b` | Length zero, initializer unwinds | `0x6403fc0` | `0x161bce0` |
| `0x39167d9` | Length at least two, EF 01 validation fails | `0x64040c0` or `0x64040e8` | `0x161c3f0` or `0x161c4c0`, respectively |

[Bounds](bounds.tsv) uses the integration columns, with quoted empty final
fields for open calls. [Conditional cases](conditional.tsv) records the
separate input assumptions. Multiple cases per instruction carry no
additional site credit. A bound applies whenever the call is reached.
Whether a particular unwind or allocation parity occurs remains unmeasured.

## Why the decoder has a closed producer set

The [previous analysis](../RE-009-i3910-indirect-fp/README.md) traced visitor
stores, caller spills, and the zero-length fallback. [This replay](reader.py)
also checks which stores can contribute to a successful result. It follows
signed table entries, ordinary edges, LSDA handlers and reaching definitions
using the original FDE-local analysis. The return checks track the last
certified result source along every path after excluding contradictory edges.
The report records the source instructions, guards, table digests and FDE
hashes. The argument assumes valid Rust values, the recovered aggregate ABI,
callee-save discipline, no unmodeled alias writes, and the documented
non-returning helpers in [flow.py](../RE-009-i3910-indirect-fp/flow.py).

* Wrapper `0x3d484f0` sets the reader's cached marker byte to 1. This forces a
  fresh byte read. `0x3916520` calls `0x31a0a10` with `edx=1`. Literal bytes
  above `0xdf` go to numeric handling before the primary switch. Valid cached
  markers, if supplied by a different typed caller, also fit the 225-entry
  discriminator. The extension and numeric switches have 18 and 33 entries.
  All 276 cells land at decoded instruction boundaries.
* At reader offset `+0x4d0`, the only reaching definition of `dl` is the
  mode argument. Mode one bypasses visitor `0x3efa580`. The map and extension
  visitors and twelve numeric diagnostics have straight-line returns tagged
  one. All sixteen exits of `0x3435d00` produce that error, either directly
  or through the diagnostics. This also excludes the apparent map success
  branch. The sequence copy, invalid-UTF-8 raw copy and direct visitor
  paths account for every remaining successful result.
* Raw visitor `0x3efa220` returns the static table for zero and selects the
  promotable table by allocation parity otherwise. Hex helper `0x167afd0`
  writes the **same** `rsi` into capacity and length at `+0x239` and
  `+0x240`. Both failures store the signed minimum, caught by the negation
  overflow branch in `0x3efaeb0`. The unequal-capacity shared case therefore
  cannot return a decoded string.
* Array visitor `0x3efaab0` returns static immediately at count zero. For a
  positive unsigned 32-bit count N, the first iteration has capacity N,
  length zero and `ebp=N-1`. After k accepted items and before the next one,
  length is k, `ebp=N-k-1` and k is less than N. The comparison at `+0x10c`
  bypasses growth. Each successful element increments length once. Adding
  `0xffffffff` to `ebp` clears carry exactly when its prior value was zero.
  Thus `jae` at `+0x64` exits with length N, including N equal to one or
  `0xffffffff`. Failure to read an element yields an error. Neither growth
  nor the unequal-capacity shared return is attainable on this path.
* [The consumer checks](consumers.py) establish which length tests dominate
  the calls, including the LSDA edge `0x39167f1 → 0x391680d`. The empty
  reader result uses the bytes crate's static table. The encoders' separate
  static fallback would select a different one-byte return stub. The
  [linked allocator](../RE-002-node115-jemalloc-source-link/README.md)
  identifies `_rjem_malloc` and `_rjem_sdallocx`. We retain both parity
  alternatives because this proof does not model the allocator's runtime
  freelists or alignment invariants.

## Which answers depend on the incoming bytecode

The [decoder](../RE-009-i3910-contract-decoder/README.md) copies an accepted
23-byte EF 01 value into the 128-byte Arc allocation. Legacy analysis at
`0x5bde030` can preserve the input table or build a replacement after
padding. The table at output `+0x20` has exactly five reaching definitions.
The static replacement requires zero buffer length. Both copies place the
table at Arc offset `+0x30`, buffer length at `+0x40` and original length at
`+0x50`. The encoders require original length at most buffer length and
invoke clone only for a nonzero original length. Consequently the zero
replacement cannot feed a nonempty clone.

| Encoder calls | Accepted EF 01 object, unchanged | Nonempty legacy object, unchanged | Zero prefix |
| --- | --- | --- | --- |
| `0x38dc95d`, `0x39163a7` | `0x161c5d0` or `0x161c620` | Same pair or `0x161bcf0` | Clone skipped |
| `0x38dca08`, `0x38dcc70`, `0x391648a`, `0x3916508` | `0x161bc50` | `0x161bc50` | `0x44e5d40` |

[Dispatch analysis](dispatch.py) checks the 9,360-byte [bytes 1.11.1
link](../RE-002-node115-bytes-block-link/README.md), all 58 pointer
relocations in its data group, the five method slots per table, and the
[encoder fallback](../RE-009-i3910-contract-encoder/README.md). Source
interpretation follows the pinned [Bytes](../../../src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/bytes.rs)
and [BytesMut](../../../src/node115-l1-block-number-precompile/vendor/bytes-1.11.1/src/bytes_mut.rs)
implementations.

On an existing shared allocation, a clone increments the count at offset
16. A still-tagged vector goes through `0x161bec0`, allocates 24 bytes,
initializes a count of two and attempts a locked compare-exchange on the
original data word. On failure it increments the winning allocation's
count and frees the unused header. Both paths return table `0x6404008`.
The original table can remain promotable. Its drop inspects the data tag.
A shared drop decrements the count, releasing the backing allocation and
header only on the last reference. Replacing the clone's length with the
original prefix length leaves its table and data word intact. The same
stack copies feed ordinary and exceptional cleanups.

The outer entry pointers at `0x38dc850` and `0x3916360` lack a complete
constructor census. The ELF contains **56 separate static clone/drop
pairs** with the same conversion methods. Each clone names its own table.
The BytesMut table `0x6404170` instead uses a count at offset 32 and
returns itself. These are concrete alternatives to a universal four-table
model, with no claim they all reach either encoder. In 14,292 overlapping
five-pointer windows whose RELATIVE targets are FDE starts, 199 other
windows have the same false-returning uniqueness stub. None has a direct
locked instruction in the first method. That narrow check cannot exclude
alternate code generation, an outlined owner increment, custom owners or
other unseen producers. All six global target sets remain open.

## Reproduction

Run from the repository root with Python 3.12, Capstone 5.0.7 and the
authenticated ELF. [Input hashes](INPUTS.sha256) pin the relevant helper
versions, comparison reports, source and prior classification. The optional
integration check accepts the original open entries or these exact bounds.

```sh
p=research/work-items/RE-009-i3910-evm-receivers
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
shasum -a 256 -c "$p/INPUTS.sha256"
python3 -BO "$p/verify.py"
python3 -BO "$p/verify.py" --integration
```

For a fresh copy, pass `--export` with a scratch directory. The default
run compares all three generated files byte for byte. [Records](records.json)
include 282 decoded FDEs across this proof and the alternative-table scan.
The 19 negative controls change private decoder views or relocation
mappings one at a time. They test result tags, mode and length guards,
the array loop, aggregate copies, promotion, reference counts, clone spills
and table identity. [Offline logs](offline.log) include local and single-CPU
Boat runs. An older Boat snapshot initially failed the tool digest check.
The isolated rerun used the pinned helpers and the remaining repository
imports from the base checkout. No captured executable was run.
