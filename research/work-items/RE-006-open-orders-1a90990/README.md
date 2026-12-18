# RE-006 #3915 · OpenOrderTracker, Relationships, Half and TwapTrigger MessagePack readers

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base dd2f2e06a85fea2d88815b75da932743a0de2825, plus tracker.py from
RE-006-twap-seq-1846b90. Can the earlier masked Rust readers account
for their field selection, byte-sequence fallback and cleanup edges in
all their copies?

## Evidence

ELF VAs, half-open .text FDEs. Each row uses the corresponding address
column in addresses.txt (first three) or relationships.txt (last three).
The first three callers each reference open_order_tracker and have two
call sites. The remaining six are the previously compared OrderCore
readers, each calling its Relationships reader at +0x332 and +0x1525.

| Enclosing FDE starts | Reader | Raw equal | Byte visitor | Bucket drop or field visitor |
|---|---|---:|---|---|
| 0x1929ae0 | 0x1a90990..0x1a920bc | 5626 | 0x1864760 | 0x1883150 |
| 0x32daf90 | 0x304b7e0..0x304cf0c | 5625 | 0x2febae0 | 0x300a630 |
| 0x4b21510 | 0x4b413c0..0x4b42aec | 5632 | 0x48388e0 | 0x4857ba0 |
| 0x19c5200, 0x1abd6f0 | 0x1aa5b70..0x1aa71d2 | 5421 | 0x180d310 | 0x1811cb0 |
| 0x32642d0, 0x32c1970 | 0x30786b0..0x3079d12 | 5411 | 0x2f920c0 | 0x2f96d80 |
| 0x4a73e70, 0x4b4e780 | 0x48d3360..0x48d49c2 | 5423 | 0x47e4ac0 | 0x47e9590 |

The OpenOrderTracker readers pass the same map through both sequence and
map paths. The calls with displacement at +0x599 and +0x909 select the
2,433-byte UserData pairs reader in each copy. The addresses are 0x1b65690,
0x3362340 and 0x49438a0. The 12 bytes user_to_data immediately precede
the expected string "struct OpenOrderTracker with 1 element". Its record
has a relative pointer to that string. The byte visitor reached via +0xd13
uses the same expected record, Expected::fmt vtable and invalid_length
target. The independent Rust schema is SeqMap<User, UserData> in the
pair-contexts harness. Exact generic type names remain an inference.

The Relationships readers call VecVisitor<Oid> through +0x1a8 and +0x59c
and use the byte visitor via +0xd5b. The exchange-book harness declares
children as Vec<Oid>, parent and sibling as Option<Oid>, all defaulted.
The field visitors via +0x94e have a decrement and unsigned comparison
against seven, then eight signed dispatch entries. Lengths 1, 6, 7 and 8
select offsets 27, 119, 66 and 158. The comparisons there spell c/p/s,
parent, sibling and children. Lengths 2 through 5 select +214. The three
one-byte literals agree with the reader's duplicate-field paths.

## TwapTrigger

The exchange-book build also permits a market assignment through the
TwapTracker waiting field compared in RE-006-twap-seq-1846b90. The table
order is the address column order in triggers.txt. paths.txt gives two
direct paths per row, starting at the waiting map FDE, alternating branch
site and destination through WaitingTwap, then ending with the trigger
destination. The initial tracker call displacement is at +0x26c for the
walked-map copies and +0x26e for the exchange copies. Both paths converge
on the same WaitingTwap reader, which calls the trigger at +0x4a7 and
+0x1065. Intermediate FDEs are edge witnesses only.

| Tracker | Inferred market | WaitingTwap | TwapTrigger | Byte visitor |
|---|---|---|---|---|
| 0x1909810 | Spot | 0x1c2f940 | 0x18c4df0..0x18c593a | 0x1847080 |
| 0x1c0a6c0 | Perp | 0x18cd4f0 | 0x1b3c0d0..0x1b3cc1a | 0x1846f60 |
| 0x3235f10 | Spot | 0x32b51b0 | 0x31e6fe0..0x31e7b2a | 0x2fcd910 |
| 0x3135b00 | Perp | 0x33bcfd0 | 0x3356f80..0x3357aca | 0x2fcda30 |
| 0x48fa0e0 | Perp | 0x4bbe170 | 0x49cba40..0x49cc58a | 0x481f130 |
| 0x48d49d0 | Spot | 0x4925b20 | 0x4af1510..0x4af205a | 0x481f250 |

The two market instantiations compile to identical unplaced trigger code.
Their any_num operands at +0xab consistently use slot 0x64e28f0 for
the inferred Spot group and 0x64e41b8 for Perp. Both use slot 0x64e2590
for the bool visitor. The literals are a, p, Px and "struct TwapTrigger
with 2 elements". The schema defaults a and requires p. The 282-byte
visitors at +0x73e contribute 1,534/1,692 raw bytes. The 1,838-byte key
readers at +0x13b give 5,206/5,514, counting each shared reader once
(0x18b1d70, 0x3034a70 and 0x48818c0). All nine match after placement
and are confirmations only. The key and trigger dispatch tables contribute
729 and 1,482 checked cells respectively.

## Book halves

The remaining lines of paths.txt start at the enclosing spot or perpetual
record from the tracker comparison. Each alternates call site and FDE
start through the SideMap reader. Two calls in each book select the same
SideMap, whose +0x2a2 and +0x6c8 calls select one Half. The first two
spot chains extend the observations of RE-001-foundation-spot-bytes-28199c0
and RE-001-node115-foundation-spot-level-map. The column order in
halves.txt follows this table.

| Root | Inferred market | SideMap | Half | Levels map |
|---|---|---|---|---|
| 0x1850600 | Spot | 0x17e85f0 | 0x18ddae0..0x18de71a | 0x1b5c920 |
| 0x19fd1b0 | Perp | 0x17e9d70 | 0x19fa340..0x19faf7a | 0x1bd1310 |
| 0x2fd7260 | Spot | 0x2f60ee0 | 0x326f4a0..0x32700da | 0x32be700 |
| 0x3072f70 | Perp | 0x2f6e630 | 0x33204b0..0x33210ea | 0x32f0c80 |
| 0x4827e70 | Spot | 0x47c5bf0 | 0x4a70d20..0x4a7195a | 0x49c2f50 |
| 0x4b0cef0 | Perp | 0x47b7190 | 0x4bea210..0x4beae4a | 0x49596e0 |

Again both markets have identical unplaced bytes. All six readers use
the levels literal. The any_num slot is 0x64e29e8 for Spot and 0x64e3520
for Perp. The 2,073-byte levels map readers at displacement +0x1e8 match
outside their own RELA fields. The six byte visitors at +0x71b yield
1,096/1,236 raw bytes and the three shared key readers at +0x167 yield
5,419/5,733. All nine agree after placement and are confirmations only.
The key readers start at 0x18b33e0, 0x303a450 and 0x4882f40. The half
and key dispatch tables contribute 2,187 cells.

## Comparison

The two unchanged locked harnesses each produced 16 pairwise equal
post-ThinLTO CGUs across separate builds. Eighteen disjoint complete STT_FUNC
comparisons use four distinct object bodies. OpenOrderTracker gives
16,883/17,796 raw bytes and 234 RELA fields. Relationships gives
16,255/17,190 raw bytes and 243 fields. TwapTrigger contributes 16,043/17,340 and 330 fields.
Half contributes 17,488/18,780 and 336 fields. Each matches its original census
body hash and actual relocation list. No differences outside those fields.
After target-assisted placement all 71,106 bytes agree without masks.
These replace eighteen existing orderbook candidates with prior evidence retained.
No extension to the measured denominator.

Placement files record role, decimal function size, first use offset in
hex and three or six hex symbol addresses recovered from #115 operands. Each
object symbol gets one binding per reader and its helpers. Displacements
use S+A-P, with GOT slot or PLT entry where applicable. This validates
consistency with the observed layout. It cannot predict link order.
The verifier checks seventeen GOT slots, _Unwind_Resume, error strings, the
Expected vtable, relative pointers, CIE/FDE records and applicable LSDAs.
Location checks translate vendored paths and lengths to #115 spelling
and retain line and column. It compares 1,458 and 1,440 reader dispatch
entries plus 24 field entries against compiled label relocations.

The two rightmost columns in the first table give 12 further complete placed comparisons
for confirmation only. The 200-byte visitors have 529/600 raw bytes,
the 86-byte bucket drops 212/258, the 671-byte visitors 1,899/2,013
and the 232-byte field visitors 685/696. No changes to shared shards.
offline.log preserves hashes, raw differences, field offsets and types,
caller sites, direct helper comparisons and frame bytes. Controls reject
single-byte changes throughout each placed function, every operand shifted
by eight, short/long bodies, altered dispatch cells and frame mutations.
Redirecting the Vec cleanup edge to the bucket wrapper is rejected too.

## Reproduce

Linux x86-64, rustc 1.95.0, Capstone 5.0.7, pyelftools 0.33. From the
repository root with locked dependencies available offline. The initial
pair-context build lacked six _rjem symbols. Link the allocator archive
from the serialize census. Object selection uses the linked binary's
hard link in deps to exclude unsuccessful builds. Static reads only,
neither harness binary nor either captured executable is run.

```bash
set -eu
p=research/work-items/RE-006-open-orders-1a90990
h=research/work-items/RE-008-alt-pair-contexts/harness
s=research/work-items/RE-001-node115-first-party-serialize-census/harness
e=research/work-items/RE-008-alt-exchange-book-records/harness
for i in a b; do
  out="$PWD/work/open-orders-$i"
  CARGO_TARGET_DIR="$out/allocator" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    -j 5 --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$s/Cargo.toml"
  jem=("$out"/allocator/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-*/out/lib/libjemalloc_pic.a)
  test "${#jem[@]}" = 1
  CARGO_TARGET_DIR="$out" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 rustc \
    --manifest-path "$h/b/Cargo.toml" --release --locked --offline -j 5 \
    --target x86_64-unknown-linux-gnu -- -Clink-arg="${jem[0]}"
  CARGO_TARGET_DIR="$PWD/work/open-book-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
    cargo +1.95.0 build --manifest-path "$e/Cargo.toml" --release --offline --locked -j 5
done
python3 -B "$p/orders.py" work/open-orders-a work/open-orders-b \
  work/open-book-a work/open-book-b >work/open-orders.log
cmp "$p/offline.log" work/open-orders.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_alt_state_decoders_115
```

Append --generate to the comparison command to regenerate windows.json and
bodies.bin. Use --register separately for the shared registrar and
byte_windows_io replacements, then make catalogue and make verify catalogue-check.

## Gaps

The Half result drop is 182 versus 185 bytes for the middle pair and
182 versus 276 for the others. Outside the middle pair, Half and level
map drops are 116 versus 208, deque drops 581 versus 297 and tree drops
320 versus 96. These Foundation endpoints receive no credit here.

In the pair build, SeqMap drops are 204 versus 205 bytes,
Result drops are 276 versus 277/280/277, and hash table drops 151 versus
156. The Vec drop has 128 unequal bytes outside relocations at equal
length 260. All three target map/result pairs and bucket wrappers share
their respective Vec drop destination and use a 112-byte stride on both
normal and unwind paths. These corroborate the endpoints only. The middle
copies also use an address addition in place of the object's pointer load
at 0x30273d0+25 and 0x3002d50+31 before jumping to 0x3025e80.
Other direct helper comparisons can still have their own unplaced RELA
fields. Transitive data and vtable layout, original build graph, ownership
and whole-component identity remain open. No gate change. Next compare
the map drops against the allocator-api2 build of the state type harness.
