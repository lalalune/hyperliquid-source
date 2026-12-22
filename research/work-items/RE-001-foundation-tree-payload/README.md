# RE-001 #3906 · What does the tree release for a 176-byte row?

Foundation dependency rust-core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 65a2d41c78, with the [record-drop](../RE-001-foundation-record-drop/)
probe in this series. This comparison isolates the 168-byte unkeyed
payload from [the consuming collector](../RE-001-foundation-consuming-tree/).

## Observed

One complete .text FDE at ELF VA 0x2437be0..0x2437d46, unique under
the object mask. Direct E8/E9 scan found six calls in five functions.

| Caller | Sites |
|---|---|
| 0x2362530 | 0x2362701, 0x2362804 |
| 0x2431ed0 | 0x2431f11 |
| 0x247b3b0 | 0x247b441 |
| 0x24808e0 | 0x2480921 |
| 0x2dc17f0 | 0x2dc1c33 |

After a call with the address at +80, the function decrements the
counts reached through +80 and +88 using locked instructions. The
call to 0x2428dc0 takes the address at +120. The next two buffer
capacities at +0 and +32 are multiplied by 32 for sized frees.
The second capacity has a special case for the high bit alone. That
branch tests a root at +40 and calls 0x244be40 on an iterator until
the returned handle is empty. During unwinding the call at 0x2437d21
passes the base address to 0x243af50. That 203-byte helper contains
the same two frees and iterator step.

## Comparison and limits

[app.rs](app.rs) combines the counted sender layout with the
[collection choice](../RE-008-node115-consensus-vecdeque-iter-bytes/)
modeled as a vector and a vector-or-set enum. The Rust field order
puts the 80-byte collection owner first in memory but last in drop
order. Reducing both vector elements from 32 to 16 bytes with the
set unchanged preserves the 358-byte extent and all fields. Only
+0x56 and +0xb2 change from 5 to 4. This supports the two strides.
The original enum, ownership types and unused words remain unknown.

One relocation-qualified body, zero raw-identical. 298/358 bytes
agree raw and all 294/294 agree outside 16 four-byte PLT32 and
GOTPCREL fields with addend -4. All 55 CFI bytes and 68 LSDA bytes
agree. [census.json](census.json) retains the directed operands,
GOT resolutions, body hashes and differences. Both widths use the
same object symbol and relocation layout. Every single-bit change
(2864), each operand redirect, both one-byte shifts and both length
changes fail the destination-aware check.

The helper at 0x243af50 qualifies in the same build, including the
two sdallocx operands and shared iterator symbol. It receives no
additional credit. The iterator step is 958 vs 938 bytes. The
6-byte callback wrappers stand in for 581 bytes at 0x2cdb600 and
270 at 0x2428dc0. The latter directly calls 0x2ccf910 and includes
a dynamic call at 0x2428e4e. Callback semantics, that dispatch table,
slow Arc releases, allocator internals, helper unwind data and final
link remain open. No other data or vtable reference appears directly
in the compared body. No gate change.

## One build for the collector and its cleanup paths

[joint.sh](joint.sh) combines the record with the
[ring probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
using u64 keys. It takes the vector destructor's address and builds
three codegen units with ThinLTO. The 793-byte collector at 0x2362530
and the 358-byte destructor at 0x2437be0 reproduce the respective
archived object bodies, relocation fields and unwind comparisons.
[joint.py](joint.py) follows each PLT32 symbol into the emitted objects
and checks the corresponding target E8 operand. This selects the same
payload destructor on normal and exceptional paths even when the
compiler emits multiple copies. [joint.log](joint.log) records each
call site, symbol and body hash.

| Caller | Step 0x244cd00 | Payload 0x2437be0 | Iterator drop 0x24808e0 | Guard 0x2431ed0 |
|---|---:|---:|---:|---:|
| Collector 0x2362530 | 5 | 2 | 2 | 2 |
| Iterator drop 0x24808e0 | 2 | 1 | 0 | 1 |
| Guard 0x2431ed0 | 2 | 1 | 0 | 0 |

The three helpers also match outside relocation fields. The 938-byte
map step has identical CFI and 20 LSDA bytes. The 123-byte iterator
drop has four extra CFI padding bytes in the object and identical
32-byte LSDA. The 98-byte guard has identical CFI and no LSDA. The map
step is distinct from the set step at 0x244be40 inside the payload.

Lowering the inline threshold from 270 to 225 retains the collector's
object body, its unwind comparison and all 18 call relationships.
The payload destructor now has only 185 bytes, failing the 358-byte
extent check. Matching the caller alone would miss this difference.
This experiment adds no windows. The reserve helper at 0x231e050
remains 117 versus 142 bytes and vector cleanup at 0x2313020 differs
even at the correct 194-byte length. At +0x16 the probe computes
rbx+8 as the first argument. The target increments r13 then passes
rbx, calling the [whole-row destructor](../RE-001-foundation-record-drop/)
at 0x230eae0 on both paths.

## Connecting the separate vector and row builds

A second experiment in joint.sh takes both destructor addresses in
the record-drop probe. It keeps Head behind its callback boundary.
With three codegen units and import limit 100, the vector destructor
at 0x2313020..0x23130e2 matches 170/194 bytes raw and 170/170 outside
six fields. The two E8 calls at 0x2313050 and 0x23130b0 both resolve
to 0x230eae0. Their PLT32 symbols name the same local 206-byte tuple
destructor in the object. Its body and all fourteen destinations agree
with record-drop (155/206 raw, 150/150 outside fields). Both CFI
streams agree exactly, as do the 28 and 60 LSDA bytes respectively.
The two sdallocx slots, unwind transfer and panic slot are checked
separately. Redirecting either element call survives the relocation
mask and fails the binding check. Import limit 10 gives a 92-byte
vector destructor and fails the extent check.

The [existing vector comparison](../RE-001-node115-foundation-vec-drop-variants/)
already covers this FDE. This experiment checks the callee choice
without adding windows. It still needs a different compilation context
from the collector. Next test a separate crate boundary for Head so
the collector, vector and tuple bodies can be compared together.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0.
[build.sh](build.sh) compiles the MIT layout probe with the sysroot,
the record-drop rlib and the map-promotion allocator model. Two clean
builds must agree on all four downstream object hashes. The comparator
adapts record-drop. Static comparison only.

    set -eu
    p=research/work-items/RE-001-foundation-tree-payload
    d=$(mktemp -d work/tree-payload.XXXXXX)
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" > "$d/offline.log"
    cmp "$d/offline.log" "$p/offline.log"
    bash "$p/joint.sh" "$d/joint"
    python3 -B "$p/joint.py" "$d/joint" > "$d/joint.log"
    cmp "$d/joint.log" "$p/joint.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d -Mintel --start-address=0x2313020 --stop-address=0x23130e2 artifacts/node/115/hl-node
    objdump -d -Mintel --start-address=0x2437be0 --stop-address=0x2437d46 artifacts/node/115/hl-node

Use --write on the census command to regenerate the archive.
For initial registration stage the packet and run python3 -B "$p/register.py"
then make catalogue.
