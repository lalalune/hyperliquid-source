# RE-010 #3920 HIP-3 removal and argument initialization failure

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
baseline dd503be42c5e039ea5987c13e27953abb7d513f4.
Can the successful-removal path initialize an argument summary and
retain the mutation if initialization panics?

## Reproduce

From repository root with fresh work paths

```sh
q=research/work-items/RE-010-node115-exchange-halt/resume-arguments
for i in A B; do
  python3 -B "$q/check.py" resume-arguments-$i >work/arguments-$i.log &&
    cmp "$q/offline.log" work/arguments-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Both builds produced the [same output](offline.log), including versions,
flags, hashes, complete bytes and relocation records. Only rebuilt Rust
executes, using synthetic argument vectors. The replay substitutes
src/node115-hip3-disabled-record/comparison/resume_arguments.rs for
the layout-only empty initializer in scratch space and compiles against
unchanged src/node115-base/src/build_mode.rs. See the [argument
analysis](../../RE-001-node115-foundation-build-mode/) and [Once
trace](../resume-once/). No new crate or dependency.

## Evidence and comparison

All three full caller FDEs still match 308/308 after 15 S+A-P
placements each, using observed addresses and actual object addends,
no masks. Their relative +129 calls remove, +140 skips forcing on miss,
+150 branches to +174 on nonzero state. The two callbacks reproduce
78/78 each. Cell 0x64f01c0 now names a compiled args initializer instead
of String::new. Its two trim relocations correspond to calls at
0x1568e9c and 0x15695bb. The shared core trim FDE at 0x150caf0 goes
from 655/663 to 663/663 after binding both WHITESPACE_MAP slots.
Eight callback and trim relocation corruptions rejected.

The slash check at 0x15692ca branches to 0x1569663 loading assertion
text at 0x4676f8. The Once cleanup exchanges state 2 at 0x5c87f44.
The inferred consequences were exercised in fresh Rust processes.
Old code returned empty summaries twice and failed both expected panic
checks (101). New code preserved case and interior spacing, skipped
double-hyphen flags and shortened the selected program name. A trailing
slash triggered the observed assertion. Non-UTF-8 was a Rust args
boundary control. Both failures left the key removed. Repeating that
miss succeeded. A hit in the other layout removed its key then raised
a poison panic. Disabled and miss paths left the cache uninitialized.

## Limits and handoff

The initializer is 2202 source bytes versus 2364 at 0x1568de0..0x156971c.
Keep it unequal without alignment credit. Existing caller and shared
library registrations overlap completely. No new window or gate requested.
Separate comparison harness only. Process-wide sharing with other crates,
full exception metadata, placement prediction and target runtime behavior
remain open. Next compare the six calls into 0x156b230 with the source
substring search and identify the iterator and allocation differences.
