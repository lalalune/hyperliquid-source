# RE-012 #3921 · Which JSON arrays use the 168 and 344 byte strides?

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 7952b429b5. All addresses are linked ELF VAs with
exclusive ends. Static only. No request, target or generated program ran.

## Evidence

| Complete FDE | Dispatcher call | Response wrapper and call site | Element writer | Raw | Placed |
|---|---|---|---|---|---|
| 0x2ead460..0x2ead593 | 0x2f00fb7 | 0x2efc340 at 0x2efc391 | 0x2f15790 | 292/307 | 307/307 |
| 0x2eb4bb0..0x2eb4ce3 | 0x2f013e7 | 0x2ef6040 at 0x2ef6260 | 0x2f135d0 | 292/307 | 307/307 |

Both paths start in 0x2f00c30. The request names follow the existing
[orders](../RE-012-i3929-open-orders-reply/README.md) and
[subaccount](../RE-012-i3921-info-api-subaccount-drops-115/README.md)
traces. The first writer is frontendOpenOrders. The shorter openOrders
row uses a different path. The element writers independently load
references for coin, triggerCondition, children and orderType at
+0, +24, +48 and +72 on the first path and name at +168 on the second.
[census.json](census.json) includes the decoded sites, literal addresses,
FDEs and bytes. [ser.rs](ser.rs) models those fields only. The remaining
storage models size and alignment. This is a projection for testing the
sequence writers, with no full element or wire claim.

Offsets below are decimal from either array entry. After writing an
opening bracket the test at +50 skips to +210 on zero length. The
first call at +65 returns an error through +232 if nonzero. For success,
+79 multiplies length by stride. The pointer advances once and +93
subtracts one stride. A single row therefore exits at +118 to +206
without a comma. Further rows use a comma, the same element writer at
+150, another pointer advance and a subtraction at +162. The branch at
+172 loops on success. The jump at +174 returns the error without a
closing bracket. The length arithmetic assumes a valid Rust vector.
These are static control-flow observations.

## Implementation and comparison

The locked serde_core 1.0.229 collect_seq implementations with serde_json
1.0.154 are shared dependencies. The two windows belong in the info-api
shard with vendored-crates attribution. There are 584 raw-equal bytes
and 614 placed bytes, zero raw-equal bodies. Each static Rust symbol
has five R_X86_64_PLT32 fields at +66, +151, +196, +264 and +297.
The first two use the identified element destination and the last
three use reserve at 0x2ef3770. Placement uses destination minus four
minus field VA. This is target-informed. [bodies.bin](bodies.bin)
preserves the complete unplaced objects' function bytes.

Only the uniqueness scan masks those five four-byte fields. Each match
is unique across 103 same-size single-start FDEs. The two raw bodies
differ at exactly ten bytes in the five stride operands. Substituting
one for the other fails. Moving any one destination by a byte or
flipping the first opcode also fails. Both CFI programs agree exactly
with the corresponding target and neither function has an LSDA.
No direct data or vtable fields occur in the two windows.

The PIC build calls the same symbols with two GOTPCREL fields for the
element and produces 303 bytes for each sequence. Neither receives
credit. Static reserve matches 142 bytes after placement, but its grow
callee is 229 vs 233 bytes. PIC reserve and grow match all 142 and
233 bytes after placement. These are separate build controls. The
static projected row bodies are 325 vs 842 and 219 vs 371 bytes.
The row, reserve and grow destinations already have other allocations.
No helper is registered here. The failed comparisons are retained.
No compiler model for the entire target follows from these two builds.

## Reproduce

From the repository root on Linux x86-64 with the locked dependencies
available offline, use two fresh output directories. [build.sh](build.sh)
uses rustc 1.95.0, optimization level 3, checked overflow, 16 CGUs for
the rlib and four for the ThinLTO static library. It extracts compiler
objects with GNU ar. [offline.log](offline.log) records the tool versions,
two matching sets of ten object hashes and the comparison results.

```sh
set -eu
p=research/work-items/RE-012-info-array-writers-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs" "$p/top.rs"
for d in work/i24A work/i24B; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c arrays.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i24A/arrays.sha256 work/i24B/arrays.sha256
```

No gate requested. The next question is whether the full element models
can share one build with both writers and the PIC allocation chain.
The component denominator, linked data, transitive calls, unwind and
whole ELF identity remain open.
