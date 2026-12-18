# RE-012 #3921 · How does borrowLendUserState collect positions?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 7952b429b5. Linked ELF virtual addresses with exclusive
ends. Static analysis and offline compilation only. No gate requested.

## Evidence

[The query map](../RE-015-node115-info-api-query-map/query-map.json)
identifies arm 39. [census.py](census.py) checks the load at 0x2980ae5,
the saved vtable and poll dispatch at 0x2980b01. The table at 0x6442b40
has size 48 and alignment 8. Its relative relocations select destructor
0x29ec2e0 and poll 0x2979430. At 0x297949b that poll calls 0x29ddf70.
Two paths at 0x29ddfea and 0x29de78e call 0x2a47db0. Both calls at
0x2a47f0a and 0x2a4806b use slot 0x64e7088 for 0x2f0eeb0, passing
state +0x670 and +0x90. See bindings in [census.json](census.json).

At 0x2f0eeca the [user lookup](../RE-001-i3925-vaults-amount-lookup/)
uses 0x64e6498. At 0x2f0eee2 the returned map, first state pointer
+0x58 and second state pointer go to [0x369d2c0](../RE-010-node115-liquidation-scan/).
On tag 1 the reply has level 4 and no ratio. Otherwise the first
quantity at result +8 is compared unsigned to +40, +32 and +24 in
that order. The first strict greater-than selects 0, 1 or 2, with 3
for the remainder. The ratio is +24 divided by +8 in binary64 and is
present for nonzero denominator. Both paths reach 0x2f0f066 and pass
the map builder a cursor plus the second and first state pointers,
in that order. The reply holds the map at +16 and level at +48.
The exact types of the quantities and the status names remain open.

The collector reads a ring of 40-byte entries for cursor tag 2 or a
tree otherwise. On either first or subsequent rows it calls 0x3c07600
with second state +72 and the key. The return is unused. It then calls
0x2f0f090 with the key, value reference and both state pointers. The
result has two groups of a word and two doubles, consistent with two
optional pairs. At 0x2f0f376..0x2f0f387 both groups are stored. A
missing lookup or excessive quotient can leave an individual pair
absent. The outer tests against 2 at 0x2eeb21b and 0x2eeb683 are
consistent with an iterator niche, distinct from the 0/1 tags in the
projection. No filtering of absent pairs follows. Empty input returns
the zero-capacity vector with aligned sentinel 8. Otherwise allocation
starts at a minimum of four 56-byte entries.

In 0x2eed480, lengths 0 and 1 skip sorting, 2 through 20 take insertion
sort, and 21 or more reach the other stable sort. Deduplication compares
the first eight bytes and swaps all 48 payload bytes on equal keys at
0x2eea4c2 and 0x2eea557. This retains the last payload in a run. Actual
duplicate keys in valid input are unestablished. Only the surviving
length matters at 0x2eed505. Through 64 rows the head starts at zero
and 0x2ee0ab0 receives minimum capacity zero. At 65 and above the tree
path at 0x2eed52f sets the first word to 2^63 after construction.

## Implementation and comparison

[rows.rs](rows.rs) adapts the MIT iterator from
[margin rows](../RE-012-info-margin-rows-115/rows.rs). The auxiliary
uses influence code generation. The external declarations stand for
observed call interfaces. Partial state prefixes cannot run this request.

| Complete FDE | Raw equal bytes | RELA fields | Placed equal bytes | Unique among same-size FDEs |
|---|---|---|---|---|
| 0x2eed480..0x2eed5eb | 332/363 | 8 | 363/363 | 1/72 |
| 0x2eeb140..0x2eeb75f | 1510/1567 | 15 | 1567/1567 | 1/2 |
| 0x2eea470..0x2eea5c3 | 339/339 | 0 | 339/339 | 1/98 |

The first two implement the map policy and request-specific projection
loop. The third is rust-alloc. Raw compiler bytes are in [bodies.bin](bodies.bin).
The uniqueness scan considers single-start FDEs and skips only the four
bytes at each RELA offset. Placement compares every byte after writing
destination + addend − field VA, with addend −4. Destinations are
target-informed function, GOT or data addresses for PLT32, GOTPCREL
and PC32. Each one-byte destination shift and each first-opcode flip
fails. Lowering the map threshold to 63 changes only byte +136 and
leaves the projection loop identical.

Nine additional helpers match after placement over 4,765 bytes without
new credit. The tree and map builds reach the same insertion sort
through two equal object symbols. Its target is counted once here.
The checker follows both edges, verifies ELF imports, panic locations
and messages, compares CFI and checks LSDA site tables. The map,
tree builder, bulk push and shrink objects have four extra trailing
zero CFI bytes. The other eight comparisons have matching CFI.

The 0x2f0eeb0 caller remains 473 versus 478 bytes with a GOT call to
totals where the target calls directly, different tag branching and
block order. Both drift entries 0x2eeea80 and 0x2eee750 are 247 versus
239 bytes. All three negative comparisons retain full bytes and source
relocations. No credit for these, the vtable functions, lookup, totals,
check or paired projection. Deeper sort, linked exception metadata,
complete data layouts and component identity remain open. Next rebuild
0x2f0f090 against the two reserve multipliers at +0x58 and +0x78.

## Reproduce

Run from repository root with cached locked dependencies. The existing
harness supplies jemallocator. [build.sh](build.sh) pins rustc 1.95.0,
optimization level 3, checked overflow, 16 rlib CGUs and five staticlib
CGUs with ThinLTO. [offline.log](offline.log) records tools, object
manifest hashes and both comparison runs. The scripts never run an ELF.

```sh
set -eu
p=research/work-items/RE-012-info-borrow-lend-rows-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i25A work/i25B; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i25A/rows.sha256 work/i25B/rows.sha256
```
