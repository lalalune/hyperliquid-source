# RE-012 #3921 · Token annotation query result construction

Component under study is info-api. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `21d8f475121c0112db234857c34d73cedbb31ecd`. Static ELF virtual
addresses throughout. Which state iterator feeds tokenConciseAnnotations,
and does storage selection count duplicates?

## Observations

The [query map](../RE-015-node115-info-api-query-map/README.md) identifies
arm 47. Both paths in its [timed read](../RE-012-info-timed-reads-115/README.md)
call 0x2cfa3f0, at 0x2a5b352 and 0x2a5b470. The callee passes state +0x90
along with a 72-byte cursor. At state +0x2f8 a negation overflow selects
a tree iterator. Otherwise two slices of 24-byte entries are formed from
capacity, buffer, head and length. This matches the Rust enum of BTreeMap
and VecDeque iterators in [notes.rs](notes.rs).

The call at 0x2cfa4e3 reaches 0x2381930. That collector calls 0x294cb00
at 0x2381950 and 0x2381ad2, first with the cursor and its trailing reference
at +0x48, then on a local copy. The [assets iterator](../RE-004-i3908-b17-balance-row-and-token-extras/README.md)
uses the value of each index entry as a token number. It skips class
members via 0x64e4ec8 and absent records at token +0x80. The copy slot
0x64e4dd8 resolves to 0x2f05140. The bounds failure path references
0x64768d8, a Location for l1/src/spot_meta.rs line 119 column 33.
This connects that iterator to the query. It does not establish the
meaning of the 16-byte index key.

The vector length at 0x2cfa4fc selects a sort for two or more rows.
Counts 2 through 20 call 0x26c82b0. At 21 the large sort goes through
0x64e7fb8 to 0x4f3baa0. The reduction at 0x231a970 compares adjacent
qword keys and swaps the later 72-byte payload into the survivor before
dropping the displaced value at 0x2311360. The retained payload is the
last in each *sorted* run. Original tie order through the large sort
remains unverified. At 0x2cfa51f the reader compares the **post-reduction**
count to 64. Up to 64 it builds a deque and calls 0x24d64b0 with zero.
Above 64 it passes an owning iterator to 0x23b1980 and writes the tree
sentinel. Thus 65 sorted rows with one duplicate pair take the deque path.

## Independent comparison

The [record](comparison.json) contains both full streams, placements,
FDEs, call-site tables, dynamic bindings, incoming call bytes, collector
and iterator bytes. The comparator reuses the digest and ELF readers
from query cleanup and timed reads. The two fresh builds gave these results.

| ELF FDE, end exclusive | Rust bytes | Raw equal | Fields | Placed equal |
|---|---:|---:|---:|---:|
| 0x2cfa3f0..0x2cfa624 reader | 564 | 522 | 11 | 564 |
| 0x2ddd210..0x2ddd273 vector drop | 99 | 91 | 2 | 99 |
| 0x231a970..0x231ab74 reduction | 512 vs 516 | extent mismatch | 2 | uncredited |

For the first two rows every field is checked by symbol fragment, type
and addend before applying S + A − P, A = −4 (PLT32 direct call or GOTPCREL
slot). No masks. Changing each placed field independently breaks equality.
CFI bytes and all six reader LSDA call-site ranges agree. The vector drop
has no LSDA. One codegen unit gave a 558-byte reader without the final
panic call. Four produced 564 bytes with different cleanup ordering.
Two units reproduce the distinct unwind behavior of vector and deque
destruction. These are probe choices, not recovered compiler settings.

The reduction emits different basic block order. A separate traversal
compares all 109 reachable instructions, retaining non-branch instruction
bytes, absolute call destinations and both successors of every conditional
branch. It renumbers instructions in traversal order and expresses jne
as je with exchanged successors. Only unreachable nop padding may be
skipped. Inverting the second key comparison at +0x178 without exchanging
successors is rejected. The comparator also checks threshold operands,
destinations and the three counts around each unsigned branch. These
checks do not establish reduction byte or unwind identity.

The allocator and annotation layout follow the [paired registry scans](../RE-007-node115-dex-registry-identity-batch-1/README.md).
The reader uses a local forwarding edge to an external projection and
an external large sort. The small sort keeps the comparator argument
observable. The single-move owner and representation are codegen models.
Bindings use target-informed addresses. Helper bodies beyond the two
complete comparisons, CIE and personality, final data placement and
whole-component ownership remain open. The iterator and vector drop
already have owners. The reader operates on registry state and has no
direct info-api source location here. No cross-component registration,
twin credit or gate change. Next compare 0x2381930 with the actual
filter-map specialization and settle the reader's ownership.

## Reproduce

Run from repository root on x86_64-unknown-linux-gnu with the locked
allocator cached. The [log](offline.log) records versions and hashes.
The query cleanup package supplies the allocator rlib only. Neither
captured programs nor the comparison object execute.

```sh
set -e
p=research/work-items/RE-012-info-token-annotations-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/notes.rs"
for d in work/i15a work/i15b; do
  cargo +1.95.0 build --manifest-path research/work-items/RE-012-info-query-cleanup-115/Cargo.toml --release --offline --locked -j5 --target-dir "$d"
  deps="$d/release/deps"
  mkdir -p "$d/reader"
  rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C relocation-model=pie -C codegen-units=2 -C llvm-args=-disable-branch-fold --out-dir "$d/reader" --emit=obj --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) -L dependency="$deps" "$p/notes.rs"
  python3 -B "$p/compare.py" "$d"
done
```
