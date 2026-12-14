# RE-002 · Rust Error descriptions adjacent to JSON error tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Follow the vtable layout recovered for [serde_json::Error](../RE-002-node115-json-error-cause-link/)
to the same default core::error::Error::description method elsewhere.
[Wave 5 serde HTTP](../RE-002-node115-thinlto-wave5-census/w5_serde_http/)
unit 03, table 581 gives the description slot at +64 and function section
424. The [43 measured FDEs](windows.json) are credited only to rust-core.
Their vtables may correspond to many different concrete error types.

## Independent placement

Exclude all 43 intervals before the vtable and literal census. The slot
at +64 must reference a 13-byte FDE. Check the secondary Display table
and the function slots at +24, +32, +48, +56, +72 and +80, including
the 14-byte type_id and one-byte provide extents. The resulting 58
distinct candidates include one different implementation. At 0x14cb1b0
the code returns a 41-byte parser message and fails the default method
comparison even with its own string address.

Group the remaining 57 FDE starts by 16-byte adjacency. There are
30 groups. The compiler literal appears 31 times in .rodata.
Independent full methods 0x15e0da0 and 0x1695d60 fix the string
addresses in consecutive groups. Exactly one intervening literal at
0x46d483 has no corresponding default group. Exclude it from ordering,
then assign the other string occurrences to groups in address order.
This empirical ordering agrees with all 14 independent default witnesses.
The 15 witnesses include the three earlier JSON descriptions and their
three preceding uncredited neighbours. All remain outside this packet's
credit. The [comparison](linked-comparison.json) preserves group order,
all literal addresses, the custom override and 118 vtable references to
the 43 measured methods.

## Results

The 43 raw compiler bodies agree on 387 bytes. Resolving one PC32
field per body gives **559 of 559** without masks. The methods use 23
distinct literal copies. All CIE and FDE comparisons pass. These methods
have no LSDA. Each shifted start and compiler byte perturbation fails
comparison or invalidates a relocation. Shifting each binding by eight
produces 45 differences in 43 trials. All 1,333 alternative addresses
fail with 4,152 differences, including the extra literal and the custom
message address.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and the cached Wave 5 lock.

```sh
set -e
p=research/work-items/RE-002-node115-json-error-descriptions-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler roots. Neither
node nor harness was executed. Concrete implementors, remaining vtable
slots, complete data placement and whole-ELF equivalence remain open.
