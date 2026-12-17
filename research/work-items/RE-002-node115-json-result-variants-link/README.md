# RE-002 · Additional JSON Result cleanup variants

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 2](../RE-002-node115-thinlto-wave2-census/),
[Wave 3](../RE-002-node115-thinlto-wave3-census/) and
[Wave 20 B](../RE-005-node115-wave20-serde-json-b-census/)
probes reproduce 155 additional Rust core::ptr::drop_in_place methods.
The [windows](windows.json) list every start and original compiler section.
Credit only these FDEs to rust-core. The compiler names give example
Result types and the linked fields give their helper addresses. Original
payload types and the identity of the code invoking them remain open.
The comparison groups compiler aliases across seven codegen units by
source symbol. Only 26 FDEs have one candidate in this search.

| Linked body bytes | FDEs | Payload field offset | Other nested helper |
| ---: | ---: | ---: | --- |
| 83 | 21 | 52 | serde_json::error::ErrorCode |
| 85 | 43 | 54 | serde_json::error::ErrorCode |
| 89 | 11 | 58 | serde_json::error::ErrorCode |
| 93 | 26 | 62 | serde_json::error::ErrorCode |
| 127 | 16 | 64 | std::io::Error |
| 131 | 26 | 68 | std::io::Error |
| 198 | 12 | 151 | serde_json::error::ErrorCode |

## Independent placement

Exclude all 155 measured intervals from witness reads. The
[external slots](../RE-002-node115-thinlto-external-slots-link/)
resolve the allocator and unwind references. Apply those bindings to the
206-byte I/O destructor in alloy25 unit 13 and the 242-byte ErrorCode
destructor in unit 00. Full comparisons against disjoint FDEs return 77
and six candidates respectively. Select the uniquely nearest candidate in
the compiler's named family and retain the runner-up. This layout rule
selects 0x158a3f0, 0x3f38b20, 0x1daeb80 and 0x525c020.

Each measured method has a separate external caller. Check a direct call
to the measured start, then inspect every direct call to an FDE in that
caller. The `pick` rules in [rebuild.py](rebuild.py) use the surrounding
instruction mnemonics, grouped by body length. For instance, the 89- and
127-byte variants share a mov and lea before the helper call, followed
by mov and two calls. Across these callers 157 sites yield one unique
destination per caller and 130 distinct payload helpers. All 289 witness
FDEs remain outside the measured set. These patterns and locality are
empirical for this build. No independent type or ownership claim follows
from the placement.

## Results

Before placement 13,648 compiler bytes match directly. Linking 465 PLT32
and 352 GOTPCREL fields produces **16,609 of 16,609** without masks.
Every CIE, FDE and all 2,076 bytes of exception tables agree. All 155
one-byte start shifts and 16,609 single-byte compiler perturbations fail
the comparison or invalidate a relocation. Moving each binding by eight
gives 845 differing bytes across 817 trials. All 99,045 alternate bindings
fail with 359,223 differing bytes. The [comparison](linked-comparison.json)
retains every placement, alias, unwind record and control count.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached inputs for the
six pinned locks. Wave 3 may require the same OpenSSL development prefix
as the original probes.

```sh
set -e
p=research/work-items/RE-002-node115-json-result-variants-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects" --sj "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records paired Wave 2, 3 and 20 B object
replays. Neither harness nor node was run. Further variants, the nested
helper bodies, data layout and whole-ELF equivalence remain open.
