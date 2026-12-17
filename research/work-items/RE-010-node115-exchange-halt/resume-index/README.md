# RE-010 #3920 · Can metadata carry change the resumed row?

DEX registry on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 61c80f407ad153fc9a322097041ff38a1f0444ed. The
[exchange comparison](../resume-owner/) exercised small indexes. This
packet joins its Rust resolver, stake callback, disabled test, removal
and dispatcher stores with arithmetic and missing-row panic outcomes.

## Reproduce

At repository root with fresh work names. No new dependencies. Only
independent Rust executes. Target instructions are interpreted statically.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-index
for i in A B; do
  python3 -B "$q/check.py" resume-index-$i >work/index-$i.log || exit 1
  cmp "$q/offline.log" work/index-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

The [log](offline.log) includes build flags, source hashes, tool versions,
FDEs and target bytes. The initial 832 cases and object results belong
to the unmodified parent replay. The second executable replaces only
main with cases.rs. Both builds of the new 30 inputs agree. Target lines
record (Main PDI, count, match index, row one disabled, guard), resolved
asset if present, outcome, stake invocation and membership of Main 9999
and row one 10000. Guard 0 bypasses, 1 refuses, 2 accepts. Rust compares
the last four fields. The intermediate asset is read at 0x2c48f73
from stack +0xf8 on target success.

* With 10001 entries on Main, match 9999 removes there. Match 10000
  reaches row one via 0x2bee530 and either removes there or returns
  0x178. No local-index cap appears in this path.
* PDI 1844674407370956 misses on an empty vector and overflows on the
  first nonempty entry. One less reaches usize::MAX at index 1615.
  Stopping there succeeds even with another entry. Reaching 1616
  overflows before name equality. Both arithmetic failures precede stake.
* A resolved but absent row (asset 20000 or usize::MAX) reaches unwrap
  with 0x156 at 0x2bee641 unless stake refuses first with 0x11a.
  Interpretation stops before unwrap. Rust catches the corresponding panic.

The two overflow calls in 0x421a8b0 use RELATIVE slots 0x64df520
and 0x64df870. Following both to the common formatting call boundary
yields distinct add and multiply messages. The location pointer at
0x6483fb0 (.data.rel.ro VA minus 0x2000 for file offset) resolves to
l1/src/asset/pdi.rs:32:14 in both cases. The log records the encoded
lengths and bytes. Corrupting the multiplier, unsigned carry branch or
row division shift changes an outcome. Initially the carry mutation
tested at an already overflowing input produced the same panic. Case 6
detects its premature failure on a valid addition.

## Limits

The large synthetic rows test order and arithmetic. Admission reachability
is unknown. Memory allocation, equality, copies, free, error drop, stake
answer and set membership are hooks on the target side. Once is complete.
No claim about unwind cleanup, panic formatting beyond message selection,
or new compiler windows or gates. Next isolate the allocation and failure
calls causing the 291 versus 284 byte metadata mismatch.
