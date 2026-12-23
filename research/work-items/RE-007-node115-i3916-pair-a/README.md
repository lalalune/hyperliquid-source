# RE-007 #3916 · Spot risk selector and its two-leg product

Linux x86-64 node #115, component `risk`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c46f43fc0e5afb0a7209083e0039c82aabd73194`
(paired main). The local origin/main snapshot `3974bc7c9ec8aebb7645b708bee125ae837187e0`
had no intervening changes to the selector, its evidence or the risk shard.

Can the Rust selector at `0x3bf61d0` call a matching scaled product and
both lookup specializations in the **same compiler object**? The
[registered route](../RE-007-risk-spot-price-route/README.md) used an
opaque combine function. Its replay checked helper stability across builds.
This packet replaces that boundary with the owned decimal arithmetic and
places all seven direct selector transfers using disjoint #115 callers.
The selector's **13 register differences remain**.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python
3.14.10 standard library and GNU binutils 2.47. The script invokes rustc
serially. Only the new Rust fixture executable runs. No captured execution,
network, Cargo resolution, registry changes or gate request.

```sh
set -e
p=research/work-items/RE-007-node115-i3916-pair-a
w=work/i3916-pair-a
export LC_ALL=C CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh" "$w/first" --tests
bash "$p/build.sh" "$w/second"
cmp "$w/first/route.o" "$w/second/route.o"
python3 -B "$p/verify.py"
cmp "$w/records.json" "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[build.sh](build.sh) fixes opt-level 3, one codegen unit and overflow checks.
It compiles vendored equivalent 1.0.2, hashbrown 0.15.2 and indexmap 2.10.0
directly as rlibs. This standalone probe has no Cargo graph or lockfile.
Source paths are remapped to the observed compiler strings for Location
comparison. The vendor prefix is a literal from the target. The versions
are sufficient build inputs, with original licenses retained.

## Evidence

Change types: non-ui

Test results: Two byte-identical objects, 3 Rust tests passed, 6 complete
FDEs compared. [validation.log](validation.log) records the base, input
hashes, tool versions, commands and results. The coordinator owns repository
checks. Local PR refs were empty and no online PR search was performed.

Proof of change: The pre-placement selector reproduces the registered
`node115-risk-spot-route-3bf61d0` source hash and extent exactly. Its
`R_X86_64_PLT32` at +0x2dc now references a 421-byte definition of
`combine` using [the assets kernel](../../../src/node115-assets/src/scaled_product.rs).
The independent call at `0x3c4a168` selects `0x3c201e0`. Applying
`S - 4 - P` at `0x3bf64ac` gives `e9 30 9d 02 00` including the
preceding opcode. All 421 bytes of that callee match after placing its six
panic operands. The selector gains 69 equal bytes at its 19 fields.

Runtime logs: [records.json](records.json) retains unplaced, placed and
target hex, hashes, ELF relocation symbols and addends, FDE rows, xrefs,
Location contents, GOT referents, controls and residual triples
`[offset, compiled, target]`. Only initial export added `--export`.

### Observations

Addresses are original ELF VAs. The six .text file offsets are VA minus
0x1000. GNU readelf decodes .eh_frame extents. Each compared range also
has a same-size, section-spanning Rust STT_FUNC. The incoming valuation
fold loads GOT 0x64e78d0 at 0x3bf4db2 and calls r13 at 0x3bf4e3b.
The selector spans [0x3bf61d0, 0x3bf6514).

| Rust role | VA | Bytes | Raw equal | RELA fields | Equal after placement |
|---|---|---:|---:|---:|---:|
| Selector | 0x3bf61d0 | 836 | 754 | 19 | 823 |
| Hash | 0x47172c0 | 371 | 367 | 1 | 371 |
| ID lookup | 0x3ed2180 | 244 | 212 | 8 | 244 |
| Asset lookup | 0x3ed2b10 | 244 | 212 | 8 | 244 |
| Product | 0x3c201e0 | 421 | 397 | 6 | 421 |
| Shared writer | 0x45927a0 | 471 | 471 | 0 | 471 |
| **Total** | | **2,587** | **2,413** | **42** | **2,574** |

One body is raw equal, four more match after placement and one remains
unmatched. Outside 42 four-byte fields, 2,406 of 2,419 bytes agree. Final
comparisons use no mask. No instructions are reordered or copied from #115.

- The separate [book check](../RE-007-node115-risk-book-chain/README.md)
  at 0x3c09af0 supplies the hash and probe destinations in lookup order.
  The selector uses the same sequence at 0x3bf6232/42, 0x3bf62bf/cf and
  0x3bf6347/57. The probes address 24-byte and 120-byte buckets.
  Two other fixed-width callers at 0x47174b4 and 0x4717624 select the
  writer. Including their widths as in the [tick probe](../RE-004-i3908-spot-meta-and-px-diff/tick-hash-chain/)
  yields the 371-byte hash here. The earlier route build produced 355 bytes.
- The outside call at 0x5af1e11 supplies the price slot 0x64e4e90.
  Its RELATIVE addend is 0x3c11570. The selector jumps via that slot at
  0x3bf6406 or loads it into rbp at 0x3bf6471 for calls at 0x3bf6481 and
  0x3bf648f. The latter path passes the two results in rdi/rsi, the first
  pair index in rdx and metadata at receiver +0x10 in rcx to 0x3bf64ab.
- PC32 destinations use complete compiler Location bytes and filename
  referents. Disjoint instructions in 0x3c09af0, 0x3c4a040 and 0x3ed2280
  resolve duplicate records. The token and exponent records are unique
  in the searched RELATIVE-backed data range. GOTPCREL destinations use
  outside calls or the unique slot for 0x1680c10. The eight checked
  Locations include the [spot helpers](../RE-004-i3908-b19-wire-asset-and-scaled-product/)
  at lines 119, 590 and 1206. The verifier fixes every destination before
  comparing the six code ranges.

## Interpretation and limits

[route.rs](route.rs) adapts the MIT selector and book layout. Token
stride is 344, decimal bytes at +72/+73 and pair Vec at +80. The inferred
two-leg path reads the intermediate direct pair then the original first
pair and scales by the original pair's quote token. [cases.rs](cases.rs)
checks the read order, direct priority, missing bridge, invalid exponent,
overflow retry and second overflow with synthetic prices. An initial
fixture transcribed the overflow result incorrectly. For (2^63 + 1) and
3 with divisor 10, truncating the larger factor first gives
2767011611056432740, two less than widening first. The fixture was corrected.

Each byte's low-bit mutation changed the exact mismatch list (2,587/2,587).
Every destination shifted by eight failed (42/42). Swapping the two
equal-size probes in either direction differs at five fixed offsets
122, 123, 124, 130 and 131. The original r8/r9 allocation differences
from 0x3bf638d through 0x3bf6458 remain visible. This is a static placement
experiment. The helper windows have prior coverage. No new denominator,
full linker layout, transitive panic behavior, unwind equivalence or
component identity follows. Next replace the opaque price boundary with
the [order-book implementation](../RE-006-node115-orderbook-fde-rebuild/)
and check its ABI at both the direct and two-leg exits.
