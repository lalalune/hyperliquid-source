# RE-012 #3921 · How does openOrders start a single market?

Component `info-api`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Evidence base f76d25817e. Static ELF virtual addresses, exclusive ends.
The scope is the two 749-byte gaps in the
[per-DEX reconstruction](../RE-012-info-dex-orders-115/).

## Two call paths, one unlinked template

| Caller sites | Market FDE | FDE record | Collector site and destination |
|---|---|---|---|
| 0x22b53bb, 0x22b5452 | 0x23d3510..0x23d37fd | 0xd079e4 | 0x23d37e3 → 0x2367170 |
| 0x229ade0, 0x229ae9c | 0x23d3800..0x23d3aed | 0xd07a30 | 0x23d3ad3 → 0x2362850 |

The first path is the perpetual range. The second is the additional
spot range selected on DEX zero. Attribution follows the two previously
placed iterator steps. Both projection functions return a vector through
RDI. RSI points to the 288-byte market, RDX to a by-value 20-byte key,
and RCX to the context used by the projection.

[rows.rs](rows.rs) adapts the MIT
[book user lookup model](../RE-006-i3915-book-user-iterator/). At
+0x1a the market word at +0xe8 selects the address index. Negation
overflows only for 0x8000000000000000, selecting the tree. An absent
root misses. The tree compares 20 bytes via memcmp, with keys at
node +0x3d0, length at +0x4ae and child pointers at +0x4b0. A hit
selects an 88-byte value starting at node +8 plus 88 times the index.

For the other representation the call at +0x11a searches a sorted
deque. The error bit misses. Even on success, index >= length misses
at +0x12b. At length zero every index fails. A last valid index passes,
then the code subtracts capacity once if head plus index reaches
capacity. For example, at capacity 4 and head 3, indices 0 and 1
select physical slots 3 and 0 if both are present. The pair stride
is 112 and the value begins at +24. Misses write the empty vector
words (0, 8, 0) at +0x18c without calling the collector.

## Cursor construction and first use

On a hit the code prepares a secondary iterator from value +32.
For a deque, two pointer pairs cover the split at wraparound, with
224 bytes per entry. The tree form uses the root, height and count.
The active iterator starts from value +64. In the 184-byte argument
the active cursor is at +0 with market and context at +72 and +80.
The secondary cursor is at +88 with market, user and context at
+160, +168 and +176. The Rust fields model this layout. The unused
state, full types and names remain inferred.

Both collectors read +88 **first**. Tag 3 skips the secondary
cursor, 2 takes the deque path and the tree path calls 0x2389d20.
The perpetual path at 0x2367225 tests the secondary value tag
against 2 before choosing 0x23de9f0 or 0x23ddd90. The spot path
calls 0x23e02c0. For this first projection the sentinel first word
0x8000000000000000 causes signed overflow on negation. At 0x236724b
the overflow branch goes to 0x236727a. The no-overflow branches
at 0x2367274 and 0x236291b fall through on the sentinel. Thus this
case ends the secondary range immediately, even if its cursor has
more entries. On transition both write tag 3 and inspect the
active cursor at +0. The step through 0x2386c70 rejects indices
at or beyond the slab length at market +0x90 and skips tag 2 in
272-byte slots. The projections here are 0x23db9b0 and 0x23dbe90.
These first-read observations support the trigger and resting order
interpretation in the [reply packet](../RE-012-i3929-open-orders-reply/).
They do not establish subsequent iteration or complete reply semantics.

## Comparison and controls

Each 173-instruction function has 738/749 raw equal bytes and
749/749 after placement. Of 26 single-start 749-byte FDEs, only
the two above match when masking the three four-byte ELF relocation
fields. At +0x5c the GOTPCREL destination is 0x64dfb50, checked as
a memcmp GLOB_DAT import. At +0x11b and +0x2d4 the PLT32 destinations
are 0x24c6ea0 and the respective collector. The verifier applies
destination minus four minus field VA, then compares every byte.
Each assignment matches only its own FDE. Both registrations reference
offset zero in [bodies.bin](bodies.bin). There are two distinct linked
bodies and one unique unplaced body. The shared search helper also
places fully (435/455 raw, five memcmp fields). It already belongs
to foundation's rust-alloc registration and receives no new credit.

The CIE at 0xca6ed8 agrees byte for byte. The verifier checks the
FDE references, ranges and CFI. The spot object has four extra
trailing zero CFI bytes. Perpetual and search CFI agree exactly.
None has LSDA. The two six-byte external wrappers are boundaries
for the 2,152-byte and 2,056-byte collector FDEs. Their bodies
remain unmatched. No vtable edge was observed in either market root.

Each one-bit mutation at 737 non-field positions per root fails,
as does shifting any placement by one. Changing the active cursor
to BTreeSet produces 753 bytes for both roots, with an extra register
copy. The matching BTreeMap with unit values is a compatible projection.
This does not determine which Rust collection appeared in the source.

## Offline reproduction

Run from the repository root on x86-64 Linux with rustc 1.95.0,
Python 3, Capstone and pyelftools. The probe uses the sysroot alone.
[offline.log](offline.log) records both builds. [census.json](census.json)
retains raw, linked and placed bodies, FDEs, control bytes, helper
and collector evidence. No executable is linked or run.

```sh
set -eu
p=research/work-items/RE-012-info-order-markets-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i87/C work/i87/D; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for f in pair.o control.o; do cmp work/i87/C/$f work/i87/D/$f; done
```

No gate change. The component denominator, original types, linked data,
collector and whole-ELF identity remain open. Next recover which secondary values can produce that sentinel in
0x23de9f0 and 0x23e02c0.
