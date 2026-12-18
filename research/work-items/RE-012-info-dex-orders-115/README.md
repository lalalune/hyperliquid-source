# RE-012 #3921 · Which open orders does one DEX contribute?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 5139575bb7. ELF virtual addresses with exclusive ends.
Static analysis and compilation only.

## Target observations and interpretation

The [shared reader](../RE-012-info-open-orders-115/) calls 0x2c6f300
at 0x2b7c55e for a single selection. The ALL_DEXS iterator calls it
at 0x229b0aa and 0x229b161. In the per-DEX reader the index must be
below both lengths at +0x4640 and +0x1340. Equality fails. The first
vector has stride 512 and the second 1296. Each successful lookup
drops temporary error 0x156. On failure the same tag goes to the
unwrap panic through slot 0x64df6a0.

The comparison at 0x2c6f37e consumes all 20 address bytes. Four
0xff bytes followed by twelve zeroes at 0x453b70 handle the last
four bytes in a zero-extended register. A complete match against
all ones replaces the supplied limit with 100, including when the
supplied limit was smaller. One differing byte retains the limit.

At 0x2c6f3c9 a nonzero index selects 0x2351960 over 288-byte
markets from the indexed book. Zero takes the path at 0x2c6f425.
It chains a second range from state +0x4650 and +0x4658 and uses
state +0x90 as the second context. The call to 0x2379b70 receives
one limit for the whole chain. The spot interpretation follows
the [reply analysis](../RE-012-i3929-open-orders-reply/).
The exact market projections are still external in [rows.rs](rows.rs).

The limit applies before sorting. Counts 0 and 1 skip the sort.
Counts 2 through 20 use 0x26d3f40. At 21 and above the code calls
through 0x64e7ea8 to 0x4f41ff0. At 0x26d4020 the comparison
selects unsigned +120 first, then +112 on ties. Reversing the
sorted 168-byte records at 0x2c6f530 gives descending timestamp,
then descending order ID. For example a limit of one keeps the
first emitted row even when a later market has a newer order.

## Data and helper edges

The probe reuses the MIT [error projection](../RE-007-node115-dex-registry-limits/probe/support/)
and adapts the [indexers](../RE-007-i3920-dex-registry-upper-indexers/).
Two generic instantiations keep the two local error drops and Debug
tables distinct. Their payloads are ABI models. The paths and unwrap
positions in the two modules were deliberately aligned to the target.
The verifier compares both whole Location records, resolves the
filename relocations, and checks both 43-byte unwrap literals.

| Module | Line, column | Location | Debug table | Drop |
|---|---|---|---|---|
| perp_dex.rs | 29, 29 | 0x6483e08 | 0x6484140 | 0x42320d0 |
| clearinghouses.rs | 11, 29 | 0x648b990 | 0x648c5f8 | 0x44e0810 |

Both 32-byte tables have size 112 and alignment 16. The linked
format slots both reference 0x46ef6d0. Only the table layout and
the drop and formatter roles are checked against compiler objects.
The two compiler formatters have separate symbols. Their bodies
and the original error type remain unresolved.

The chained collector calls 0x229ac90 at 0x2379b8c and 0x2379cc3.
When the remaining count is zero the step yields no row. Otherwise
it decrements the count once, asks 0x22b5310 at 0x229acd9 for the
next perpetual row and advances into the spot side only after that
first side ends. The per-market calls at 0x22b53bb and 0x22b5452
target 0x23d3510. Those at 0x229ade0 and 0x229ae9c target 0x23d3800.
They copy the full key into a stack temporary by value. Passing a
borrow instead produced 509 versus 538 and 774 versus 842 bytes in
an earlier probe. Both loops advance the market pointer by 288
before projection. Empty vectors are skipped and the current owned
iterator is preserved when returning a row.

The chained collector calls 0x22facf0 at 0x2379bb4, 0x2379d2d,
0x2379d81 and 0x2379da8. This destructor releases active inner
iterators via 0x28287a0, with the optional remaining side dropped
via 0x230c680 during cleanup. Matching helper bodies in this build
include that optional drop, the vector drop at 0x2ca0b40 and
insertion sort after placement. The 688-byte size hint at
0x229b270 agrees raw. None of these helpers is counted again.

## Whole-frame comparison

| FDE extent | Raw equal | Fields | Placed equal | Unique among |
|---|---:|---:|---:|---:|
| 0x2c6f300..0x2c6f7c0 | 1130/1216 | 22 | 1216/1216 | 11 |
| 0x229ac90..0x229afda | 783/842 | 17 | 842/842 | 43 |
| 0x22b5310..0x22b552a | 503/538 | 10 | 538/538 | 58 |
| 0x22facf0..0x22fadbe | 169/206 | 11 | 206/206 | 232 |

The reader and both market-specific steps are part of the query.
The cleanup is a rust-core
dependency. [census.py](census.py) uses the four bytes of each
PC32, GOTPCREL or PLT32 field as the only search mask for equal
length single-start FDEs. Each placement uses the destination or
slot minus four minus field VA. All bytes are compared afterward.
All 2,562 one-bit changes outside fields and all 60 single-byte
destination shifts are rejected. Two 1,216-byte negative builds
lower the all-ones limit to 99 and move the spot branch to index
one. They have one difference at +0xa7 and 320 differences,
respectively, outside their own relocation fields.

The CIE at 0x103d604 agrees after placing the personality reference
to 0x64efa28, which resolves to 0x5cad7b0. The reader FDE at
0x118ddf0 has four fewer trailing zero CFI bytes than the object.
Both iterator FDEs and the cleanup FDE at 0x10f0274 agree in full
after placing their CIE back pointers and two PC32 fields each.
All four complete LSDA sections agree. In table order these are
0x2702f0, 0x208a3c, 0x2090b8 and 0x20c7d0, with 60, 80, 40 and
52 bytes respectively and 34 sites total.

## Remaining gaps

[census.json](census.json) retains the unequal sections. The two
error drops measure 451 versus 842 bytes each. The two collectors
measure 988 versus 1,010 and 600 versus 587. The large sort gives
238 versus 258. The 6-byte external call
wrappers stand in for two distinct 749-byte market projections at
0x23d3510 and 0x23d3800. Neither is credited. The remaining helper bodies, linked data
identity and whole component gate remain open.

## Reproduce

[bodies.bin](bodies.bin) holds the four unlinked sections in table
order. [offline.log](offline.log) records two complete builds and
tool versions. Run from repository root with cached locked dependencies
and fresh build directories. The rlib uses eight codegen units and
the ThinLTO staticlib uses five, with checked overflow and opt-level 3.

```sh
set -eu
p=research/work-items/RE-012-info-dex-orders-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i78/R work/i78/S; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i78/R/rows.sha256 work/i78/S/rows.sha256
```
