# RE-001 #3929 · Order writers reached through MessagePack collectors

Component orderbook. Static Linux x86-64 node #115, ELF virtual addresses
with exclusive ends, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue base `c4898211e5a91753f8175161261137a5c96d13eb`
including the [two cancellation routes](../RE-001-node115-l1-cancel-routes/).
No registry or gate change.

## Evidence

Where can the earlier call walk lose a first-party function by stopping
at a registered dependency? [orders.py](orders.py) checks 135,313 unwind
ranges, using the same direct, address-taken and data reference graph as
the [tracker packet](../RE-001-node115-l1-tracker-drop/). It searches
all full extents of seven sizes by shape, ignoring direct branch rel32
and RIP disp32 for discovery only. It then checks inbound edges, including
pointers and possible vtable entries. No mapped panic Location or non-GOT
RELATIVE slot was found on the 40 candidates.

Ten registered [UntriggeredOrder writers](../RE-004-node115-order-record-writers/)
each call one trigger and one trailing-stop writer. Two pairs share a
trigger destination in the middle address region. This identifies 18
distinct records. Four more have the same shapes but were absent from
the previous orderbook walk. Their callers were registered generic
serialize_newtype_variant instances with unresolved caller labels.
The two 1,700-byte collect_seq bodies pass a one-byte string through R9
and push length 1. At 0x527c997 the compare against tag 2 precedes the
choice of 0x937c86 (`s`) or 0x937d4c (`t`).

| Call site | Key | Variant writer | Record writer |
|---|---|---|---|
| 0x527c9b0 | s | 0x53050f0 | 0x5a240f0 |
| 0x527c9fe | t | 0x52fff00 | 0x5a1fb40 |
| 0x52b07e0 | s | 0x5303300 | 0x5a247f0 |
| 0x52b082e | t | 0x5300ed0 | 0x5a20100 |

[delta.tsv](delta.tsv) lists each complete extent and the branch edges.
For the twelve 228-byte map serializers the path column gives caller,
collector, tuple writer, tree iterator, vector trigger writer and optional
stream trigger writer. The tuple and tree calls are siblings under the
collector. Each tuple writer is used by two collectors. The six stream
collectors also call the stream record writer directly. These paths
independently reach all ten trigger destinations. The map wrappers are
consistent with the foundation hybrid container. Keep them outside the
orderbook proposal. No market assignment follows from identical code.

Each of the 22 variant writers has exactly one call to the set of six
OrderCore candidates. Each core has both a trigger caller and a
trailing-stop caller in the same mode. Vector writers at 0x25dca10,
0x449a870 and 0x5195870 store the one-byte keys t, S, r, s and l,
with an extra inline c in the first. Stream writers at 0x25dd010,
0x449add0 and 0x5195dd0 load references to t, S, r, s, A, B and l.
A and B are consistent with the two Side variants. These are selected
key and value references in instruction order, not a complete field
list. The last core was also outside the earlier walk. The log gives
the instruction VAs for stores and the data VAs for references.

## Implementation and comparison

[build.py](build.py) uses the existing MIT order-writer harness and
lockfile, adding a plain Vec serializer, a tuple serialization reference
and [map.rs](map.rs). The borrowed iterator wraps the enum as in the
[Locus experiment](../RE-009-i3923-exchange-locus-u-tracker-115/).
Two clean builds agree on the selected unlinked STT_FUNC bytes, symbols,
fields and collector sizes and hashes. The PerpMarket candidate is a
layout probe for both markets. The specific type names remain inferred.

| Rust probe | Count | Target bytes each | Rebuilt | Result |
|---|---:|---:|---:|---|
| L1Map of Oid and TriggerOrder | 12 | 228 | 228 | Body only |
| TriggerOrder vector | 5 | 930 | 463 | Unequal length |
| TriggerOrder stream | 5 | 836 | 304 | Unequal length |
| TrailingStopOrder vector | 6 | 1231 | 1231 | Four bytes differ |
| TrailingStopOrder stream | 6 | 606 | 584 | Unequal length |
| OrderCore vector | 3 | 1527 once, 1370 twice | 1045 | Unequal length |
| OrderCore stream | 3 | 1096 once, 1062 twice | 969 | Unequal length |

[comparison.json](comparison.json) retains the original and rebuilt bytes,
relocations, parent call sites and differences. For the map bodies 2,696
of 2,736 bytes agree raw and all 2,688 outside the PLT32 field at +215
agree. The displacement resolves to a different collector each time.
Swapping any two targets fails, as does flipping a bit in any of the four
field bytes. The verifier rejects truncation and four code mutations.
The trailing-stop map has stride 224 versus 208 and fails at +118,
+128 and +138. Vec collectors compile to 863 versus 847 bytes and stream
collectors to 1,499 versus 1,451 or 1,647. These shared bodies receive
no registry credit. The vector trailing-stop probes mask only compiler
four-byte PC-relative fields with addend -4. The surviving differences
at +133, +134, +224 and +225 are two tests of the named-field flag
(cmp 1 and jne versus cmp 0 and je). No mask covers them. No byte
alignment is scored for unequal lengths.

## Provisional inventory

Apply the cancellation delta by start to the tracker members, then
[updates.tsv](updates.tsv) and the orderbook rows in delta.tsv.
The registry refresh adds 34 starts and updates 32 existing rows.
The 28 new record writers span 27,339 bytes. They add 28 failed
comparisons, counted once per target regardless of caller multiplicity.

| Scope | Proposed | Compared | Raw | Relocation only | Failed | Uncompared |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 4040 | 4029 | 719 | 3309 | 1 | 11 |
| action-dispatch | 718 | 661 | 29 | 629 | 3 | 57 |
| exchange | 755 | 747 | 255 | 491 | 1 | 8 |
| orderbook | 1219 | 1213 | 555 | 630 | 28 | 6 |
| risk | 900 | 894 | 365 | 504 | 25 | 6 |
| assets | 756 | 748 | 120 | 627 | 1 | 8 |
| fees | 398 | 398 | 76 | 316 | 6 | 0 |
| vaults | 260 | 259 | 247 | 12 | 0 | 1 |
| Union | 9046 | 8949 | 2366 | 6518 | 65 | 97 |

[offline.log](offline.log) gives the three walks per scope (direct,
then address and data edges, then possible vtable tails). With the
prior held set and known owners as stops, 2,698 unknown destinations
remain, 752 shared. This is a lower bound on unresolved work.

[crossings.tsv](crossings.tsv) tests that stop rule. Start from the union
of the lane members and the 2,698 reachable unknowns. Admit a registered
vendored-crates function if it has at least one observed caller, no non-GOT
RELATIVE slot, and every observed incoming edge is a direct branch from
the set so far. Nine rounds admit 16,996 dependency functions. Their
outbound branches identify **528 additional unresolved destinations**
(794,809 bytes), disjoint from the first walk. Thus these two searches
expose 3,226 distinct unknowns on the pinned snapshot. Paths through a
dependency supply leads only. The root column records one witness.
An unassigned intermediate can change components and missing indirect
edges or mutually recursive groups can change the result.

Seventeen destinations reference named decoder expectations. For example,
exchange 0x1ee7330 reaches 0x1f71600 through 0x1e326f0 and 0x2677580.
The destination references 0x6421d98 (Book, eight elements). Action-wire
0x36b8c90 reaches 0x3b2db30 through 0x3b5bf90, with fifteen SpotDeployAction
variant expectations. This does not settle whether the compiled symbols
are the private record implementations or a serde specialization.
Later registrations can supersede these pinned leads.

[book.py](book.py) checks the exchange example against two fresh
[trading decoder](../RE-010-alt-trading-state-json-decoders/) builds.
The market assignments use the [PerpDex and spot_books
chains](../RE-001-node115-spot-levels-27ccc70/). Each compiled sequence
reader calls its Vec visitor via PLT32 +195. The visitor in turn calls
serde_json deserialize_struct for the corresponding Book at +202.
The other market passes the masked check in both functions but has
different symbols. [book.log](book.log) records the two paths and the
compiler fields. Each code mutation fails and redirecting either call
passes masking but fails the address check.

| Path | Sequence | Visitor | Book | Raw / 1248 | Outside fields / 1076 |
|---|---|---|---|---:|---:|
| Perp | 0x1e326f0 | 0x2677580 | 0x1f71600 | 1083 | 1076 |
| Spot | 0x1e38090 | 0x267d380 | 0x1f18c40 | 1082 | 1076 |

Both Book readers compile to 12,912 versus 13,342 bytes. Their
parent bindings point to a dependency specialization with a private
record visitor. Keep these outside the proposed orderbook list.
The four parent comparisons already have registry entries and
receive no new credit. The other nested calls remain unresolved.

Other dependency callbacks, compiler folding, missing unwind ranges, data,
transitive helpers, placement and exception metadata are open. The
snapshot inherits existing registry assumptions. Next compare the
Relationships writers called at 0x25dd23c and through 0x520b3a0,
and identify the causes of the collector length differences.

## Replay

Linux x86-64, rustc 1.95.0, ThinLTO, overflow checks, 16 codegen units,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.
Use a fresh output directory under work. The build never runs the
probe or captured executable.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-order-writers
h=research/work-items/RE-010-alt-trading-state-json-decoders/harness
for d in book-115-a book-115-b; do
    CARGO_TARGET_DIR="$PWD/work/$d" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
        cargo +1.95.0 build -j4 --release --locked --offline --manifest-path "$h/Cargo.toml"
done
python3 "$p/book.py" book-115-a book-115-b >work/book-115.log
cmp "$p/book.log" work/book-115.log
python3 "$p/build.py" order-writers-115
python3 "$p/orders.py" order-writers-115 >work/order-writers-115.log
cmp "$p/offline.log" work/order-writers-115.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_assets_order_record_writers_115.py
make verify catalogue-check reproduce
```
