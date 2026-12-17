# RE-010 #3920 HIP-3 argument iterator, formatting and unwind

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 9c844f7e82bbbb3e6ad46d2692048912921e2c08.
Can the summary forced by [successful resume](../resume-arguments/)
reproduce the target iterator cleanup and both format callbacks?

## Reproduce

From repository root with fresh work paths and cached
[Wave 12 dependencies](../../RE-002-node115-collections-monomorph-census/licenses.json)

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-iterator
for i in D E; do
  python3 -B "$q/check.py" resume-iter-$i >work/iter-$i.log &&
    cmp "$q/offline.log" work/iter-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Two builds with cached dependency artifacts produced the [same
output](offline.log). The replay copies the unchanged build_mode.rs
to the library in the pinned offline workspace and builds a consumer
of cached_arguments using the workspace jemallocator. Release ThinLTO,
overflow checks, 16 library codegen units, saved objects. Log includes
input hashes, tool versions, relocations and raw body comparisons.
Static comparison only. Neither executable is run.

## Evidence

At ELF VA 0x1568de0..0x156971c, indirect calls at 0x1568e18 and
0x1568e6b resolve through RELATIVE entries to args_os and Args::next.
The first differs from the plain rustc build's args reference. The dash
scan at 0x15694ad has the one remaining external memrchr reference
(previously two). The slash scan is inline. The comparison checks
registered symbol, FDE extent and target hash for these three, format_inner
and Formatter::pad. No new comparison of their internals.

The RIP references at 0x1568eb9 and 0x1568ed2 identify two adapters
that load pointer and length at +8/+16 and +0/+8 respectively. Both
jump through 0x64df720 to 0x167fa70. The cleanup call at 0x15696ee
reaches 0x153e560. Its two deallocation operands share 0x64df4a0 with
the initializer. The normal exit advances by 24 and frees capacity
times 24. Seven static slot references include register loads, with
five additional calls through r15. Three allocation sites use 0x64df480.
The rebuilt counts agree for sdallocx and malloc. Attribution of those
two destinations is inferred from the compiled references and ABI.
Their implementations remain unchecked.

## Results and limits

Complete FDE comparisons before and after S+A-P placement with observed
slots, no masks, four single-bit corruptions rejected

| VA | Raw equal bytes | Placed |
| --- | --- | --- |
| 0x155c6e0 | 16/20 | 20/20 |
| 0x15ebba0 | 15/19 | 19/19 |
| 0x153e560 | 135/143 | 143/143 |

The three dependency intervals already have registry entries. No new
registration or gate. The initializer grows from 2202 to 2448 against
2364 target bytes. It remains unequal. The early comparison reader
required -4 throughout and rejected the search suffix relocation.
This replay preserves that -3 addend separately. No alignment credit,
process-wide cache integration, or exception metadata claim. Next isolate
the branch layout and pointer spills around the first vector mask.
