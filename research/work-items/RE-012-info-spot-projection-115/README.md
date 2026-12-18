# RE-012 #3921 · spotDeployState row projection

Info API edge into assets. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `bc5d627210` with the [selector](../RE-012-info-spot-selector-115/)
and [response cleanup](../RE-012-info-response-vectors-115/) from this lane.
Where does the value at output +208 come from, and which variable-length
fields does a successful row own? Static observations use ELF virtual
addresses and exclusive ends. Field names in [the Rust model](src/lib.rs)
are hypotheses. The [ownership ledger](../RE-001-node115-fde-component-ownership/location-functions.tsv)
places all three first-party functions in assets. The two matching searches
are already in dep-rust-alloc-01. No new registrations or gate changes.

## Observations

The selector calls 0x2a918f0 at 0x2379eab and 0x237a039. Before the
exclusion scan documented there, the builder reads an index at state
+0x570. Its two representations lead to the same 88-byte value.

* The tree uses the high-bit-only marker, root +8, height +16, eight-byte
  keys from node +8, count +0x42a and child pointers from +0x430. The
  negative running offset in rsi advances by -88 per comparison.
  Equality at 0x2a919e8 leads to node +8 + 88 × (slot + 1).
* The other path calls 0x24cc980 at 0x2a91a13 with the row index.
  A nonzero low bit or result index >= length bypasses projection.
  The hit adds the head and subtracts capacity once on wrap. From
  0x2a91a9f, the value pointer is base + 96 × physical index + 8.

The first nested index uses **twenty 0xff bytes** at 0x604f50.
The non-tree path calls 0x24c65e0 at 0x2a91ad0. A miss or out-of-bounds
index preserves zero. The hit loads a u64 at +24 of a 32-byte entry.
The tree compares 20 bytes at a time from node +0x60 via the memcmp slot
at 0x64dfb50. It advances the value pointer by eight before testing
equality at 0x2a91c0b. Equal keys converge at 0x2a91b17. Null roots
and exhausted searches preserve zero. Conversion uses 0x451210 and
0x450170, then saves the result at rsp+0x80. This lookup does not
exclude a row. On success 0x2a92513 divides that value by the entry
at 0x7cab68 indexed by token byte +73. The result goes to +208 at
0x2a926b7. Separately the unsigned word at token +280 is converted
and divided by exactly 100000.0 from 0x459510 for output +200.

| Output byte | Source and construction |
|---|---|
| 0, 8 | Optional scaled amount from state +0x590, as in the selector packet |
| 16, 40, 41 | Three words returned through 0x64e5050, then token bytes +72 and +73 |
| 48 | Copied eight-byte keys from token +80 used for exclusion |
| 72 | Decimal conversion of the word returned through 0x64e71c8, default zero when the low tag bit is clear |
| 96 | Value +0 index, collected by 0x2380b20 at 0x2a91d9b into 32-byte rows |
| 120 | Value +32 index, collected by 0x235e980 at 0x2a91e94 into 16-byte rows |
| 144 | Value +64 tree, copied 20 bytes at a time via 0x2387b20 at 0x2a91f93 |
| 168 | Optional byte buffer cloned from token +104 |
| 192, 200, 208 | Row index, fixed divisor result, special key result |

Both collectors test iterator tag 2, switch between two contiguous
slices or call the tree iterators at 0x23863d0 and 0x2388170. Both use
the token's scale for the first and subsequent values. The address
collector copies the 20-byte key, including the matched special key
if present. There is no separate skip test here. The three vector
headers and release strides agree with the earlier cleanup observations.
The GOT entries 0x64e5050 and 0x64e71c8 resolve to 0x421b2e0 and
0x3bf9d10. The probe leaves these as external Rust calls. Their types,
the string interpretation, address semantics, exact key types, traversal
invariants and the set interpretation of the third collection remain
inferences.

## Implementation and comparison

The earlier probe stopped at an external continuation with a 961-byte
builder. The new Rust probe constructs the complete 216-byte result.
An initial inline tree iterator produced 1,505 and 1,429 bytes for the
two collectors. Keeping tree advancement out of line gives the following
two-build results. The [record](comparison.json) contains unmodified
source-object and target bodies, symbol relocations, FDEs, CFI streams
and LSDA call-site data. No byte masks, truncation or padding.

| Node extent | Rust bytes | Raw equal | After placement |
|---|---:|---:|---:|
| 0x24cc980..0x24ccab7 | 311 | 311 | 311 |
| 0x24c65e0..0x24c67ab | 459 | 439 | 459 |
| 0x2380b20..0x2380f4a | 1,066 | 553 | 597 |
| 0x235e980..0x235ed58 | 1,000 vs 984 | unequal extent | unmatched |
| 0x2a918f0..0x2a92959 | 4,140 vs 4,201 | unequal extent | unmatched |

For 0x24c65e0 the five GOTPCREL fields at +0x44, +0xb4, +0x108,
+0x171 and +0x19c use S + A - P with S = 0x64dfb50, A = -4 and P the
field VA. Dynamic symbol 12 is memcmp. Both searches have equal CFI
and no LSDA. The checker rejects a shifted extent, one bit changed
in each placed field, shifted constants and ten inverted branch
predicates. It verifies the builder's compiler references to both
searches and both vector collectors as well as all 2,048 scale bytes.

The address collector's 17 diagnostic placements use the same formula
with target-informed destinations, including the tree wrapper and
source descriptor. Its 63 CFI bytes and four LSDA call sites agree
with one extra object alignment byte. The conversion in the probe
moves past the first allocation and register use differs. The other
collector and builder differ in extent and unwind data. The inline
trees, iterators, allocation helpers, source locations, external
functions, exception actions, CIEs and global link layout remain
open. No vtable correspondence is claimed. Next compare the direct
tree call at 0x2a920e2 with the probe's inline descent and isolate
the first allocation scheduling difference in 0x2380b20.

## Reproduce

From the repository root on Linux x86-64, Rust 1.95.0 with LLVM
22.1.2, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Use two fresh directories and cached locked dependencies. See
[offline.log](offline.log). No target or probe execution.

```sh
p=research/work-items/RE-012-info-spot-projection-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --check --manifest-path "$p/Cargo.toml"
for d in work/i12a work/i12b; do
  cargo +1.95.0 rustc --manifest-path "$p/Cargo.toml" --target-dir "$d" --offline --release --locked -j 5 -- -C save-temps
  python3 -B "$p/compare.py" "$d"
done
make verify catalogue-check
```
