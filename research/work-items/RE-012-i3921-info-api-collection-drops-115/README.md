# RE-012 / #3921 · Response collection cleanup

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1066c4915b before rebase. All addresses are ELF VAs. Changes
are confined to this packet, fp-info-api registration and catalogue outputs.

## Account health

Response slot 39 calls 0x2ef5180 at 0x2f013cb. Both the normal
call at 0x2f013d3 and cleanup at 0x2f0161c reach 0x2f02b40.
This 40-byte FDE ends at 0x2f02b68. Negation of the word at +16
distinguishes the high-bit-only sentinel from a capacity. Overflow
tail-calls the registered BTreeMap destructor 0x2f0e190 with +24.
A zero capacity returns. Otherwise +24 is the data pointer and
the free size is capacity times 56.

The wrapper calls 0x2f0fd90. It passes +16 for tokenToState, +48
for health and +0 for healthFactor. The tokenToState entry at
0x2ebf8b0 repeats the sentinel check, computes two spans from
capacity, head and length and scales offsets by 56. Its writer
0x2eae410 walks contiguous rows or tree nodes with the count at
+0x272, also seen in 0x2f0e190. It passes the key to 0x2ee1ee0
and the value to 0x2f0f940. The two optional fields borrow and
supply use +0 and +24. The present payload at +8 contains basis
and value. These observations motivate the VecDeque/BTreeMap
enum and two optional balances. Numeric types model storage only.

The unregistered destructor produced six raw differences and zero
outside PLT32 at +17 and GOTPCREL at +35. The wider balance variant
changes the 56-byte stride to 88 at +30. A 72-byte trial instead
produced a 44-byte body with a shift and LEA.

## Spot deployment rows

Slot 23 calls 0x2ef89b0 at 0x2f0144c. Its normal and unwind paths
call 0x2f02e80 at 0x2f01454 and 0x2f015fc. The earlier
RE-002-node115-tokio-vec-container-probes packet registered this
outer loop using a stand-in element. Here the Rust reply uses a
vector at +56 with 216-byte elements. Each iteration calls 0x2ee8750,
also reached while unwinding. Only this inner FDE is new.

0x2ef89b0 calls 0x2f05e40, whose states entry 0x2ec1280 passes
the first and subsequent rows to 0x2f05f60 with stride 216. Call
order and address calculations in the serializer identify the
following seven releases in 0x2ee8750..0x2ee8812.

| Offset | Serializer field | Allocation bytes per capacity unit |
| ---: | --- | ---: |
| 16 | spec.name | 1 |
| 168 | fullName (optional) | 1 |
| 48 | spots | 8 |
| 72 | totalGenesisBalanceWei | 1 |
| 96 | userGenesisBalances | 32 |
| 120 | existingTokenGenesisBalances | 16 |
| 144 | blacklistUsers | 20 |

The name layout follows the spec entry tail at 0x2ebcdfa to
0x2f05b70. The row frees fullName before spots despite its higher
offset. The Rust declaration preserves this order and lets rustc
choose storage positions. The 194-byte function has 28 raw differences
in seven GOTPCREL fields, zero elsewhere. Doubling the existing
balance stride changes +147. Widening blacklist rows to 28 bytes
gave 197 bytes. Element internals and the auction prefix are layout
models. The outer loop receives no additional credit.

## Per-DEX state

In slot 2 the call at 0x2f01047 reaches 0x2ef58e0. Both 0x2f0104f
and 0x2f0176b call 0x2f02990. The wrapper calls 0x2f134b0, which
writes userState at +0 and perpDexStates at +80. The latter entry
0x2ec0ff0 advances 56 bytes per row and calls 0x2f13010. Its first
field totalVaultEquity uses +24. The perpsAtOpenInterestCap entry
uses +32 and tail-calls 0x2eb07a0, which walks tree nodes with
a count at +0x112 and emits strings. The leadingVaults entry uses
+0, advances by 48 and calls 0x2ed8b10 for address at +24 and
name at +0. The order of drops gives evidence for declaring the
tree before the vector, even though rustc stores the vector first.

| New FDE | Bytes | Raw differences | Relocation fields | Other differences |
| --- | ---: | ---: | ---: | ---: |
| 0x2f02990..0x2f02a3d | 173 | 24 | 6 | 0 |
| 0x2ee8150..0x2ee82a9 | 345 | 26 | 7 | 0 |

The first loop calls the second function for each row and again on
the cleanup path. Both relocations bind to the exact Rust definition
compared here. Increasing the user prefix by eight moves the four
vector accesses at +17, +21, +58 and +138. A 28-byte address changes
the row destructor to 341 bytes. The 80-byte prefix models only the
offset of the owned collection.

The row calls the registered tree iterator helper at 0x2f0ac40.
It frees individual strings and then the names and backing store
for the vault vector. The two iterator calls have cleanup pads at
+0x144 and +0x146 converging on the registered vault vector drop at
0x2ee7b40. The verifier checks these LSDA entries and the outer
normal and cleanup row calls for slots 2 and 23. It checks the
_Unwind_Resume PLT jump and dynamic import and the cleanup panic GOT
slot against 0x1680cab and its 36-byte diagnostic. This establishes
specific cleanup edges. The complete unwind tables remain unverified.

## Perpetual metadata

Slot 3 calls 0x2efda40 at 0x2f010a6, then 0x2f02b70 at
0x2f010ae or 0x2f0174b. The wrapper reaches 0x2f18910. The
universe entry takes the base pointer and walks 64-byte rows.
0x2f186b0 takes name at +16 and marginTableId at +40. This agrees
with the first loop in the destructor, which skips zero-capacity
names and frees the backing store using capacity times 64.

The marginTables entry at +24 reaches 0x2eb8dd0 and 0x2f13b90.
The latter takes description at +0 and marginTiers at +24. The
tier writer 0x2f13a70 labels lowerBound and maxLeverage. The
destructor tail-jumps to 0x2f0d370 with +32 for a tree. Otherwise
it passes +24 to 0x2ee1bb0. The latter walks two spans of 56-byte
pairs and frees both the string and a vector of 16-byte tiers.
The call selects pad +0xb7, which conditionally frees the deque
allocation before resuming the unwind. A wider asset prefix
produces a 219-byte destructor. Asset flags, keys and numeric
fields represent storage only.

## Vault summaries

Slot 15 calls 0x2ef7330 at 0x2f01063. Both 0x2f0106b and
0x2f0175b reach 0x2f03ca0. 0x2eb9880 calls 0x2ed7b10, which
passes name at +32, vaultAddress at +72, leader at +92, tvl at
+56, isClosed at +112, relationship at +0 and createTimeMillis
at +64. The outer destructor advances by 120 and frees the name
before inspecting the relationship tag.

0x2ed8c30 distinguishes zero, one and a payload case. The verifier
resolves all three RIP-relative descriptors through ELF RELATIVE
entries and checks the length and bytes of VaultRelationship and
its normal, child and parent labels. Only parent passes +8 to the
data writer, leading to childAddresses in 0x2ed8660. Its writer
0x2ec1b70 reads the tree count at +0xe6 and passes length 20
to 0x2ede1b0. These observations support the ordered set of
20-byte addresses. Giving child a 20-byte payload in the Rust
trial moved name and mismatched the outer loop at five offsets.

The parent drop calls 0x2f0c9d0. Its landing pad at +0x91 drops
the remaining rows via 0x2ee8420, which tail-jumps to that same
tree helper for tags at least two. The cleanup call selects
+0xd5 on another unwind. A wider vault address and an additional
tag give a 222-byte outer function and change the inner tag test
at +27. No inference about invalid tags at runtime.

| New FDE | Bytes | Raw differences | Relocation fields | Other differences |
| --- | ---: | ---: | ---: | ---: |
| 0x2f02b70..0x2f02c47 | 215 | 26 | 7 | 0 |
| 0x2f03ca0..0x2f03d7b | 219 | 26 | 7 | 0 |
| 0x2ee8420..0x2ee844d | 45 | 7 | 2 | 0 |

Together with the sibling subaccount-drops packet, 32 of 34
paired direct drops have registered extents (5,250 of 6,973 bytes).
The two open direct pairs are 0x2f03390 and 0x2f03f70. The latter
is the rejected spot-state twin in the sibling verifier. The
optional --coverage report repeats this count on the current checkout.
This snapshot counts only
matching start and end pairs from the root registry and listed
shards. The inner rows above are outside that direct-call count.
This mixed set is not a first-party denominator.

## Evidence

Run from the root with pyelftools and Capstone. The verifier reuses
the sibling settlement-drops packet's #115 dispatcher and LSDA decoder,
ELF helpers and compiler arguments. Two builds must reproduce complete
unlinked rustc sections. records.json retains the raw bytes, difference
offsets, FDEs, function edges and bindings. Every four-byte operand
has addend -4 and an initial value of zero. The verifier enforces a
one-to-one mapping and checks sdallocx slot 0x64df4a0 against its
RELATIVE addend 0x635de30. No placement, literal or jump table in
the compared destructors. Flipping the first instruction or redirecting
each operand independently must fail.

```sh
d=research/work-items/RE-012-i3921-info-api-collection-drops-115
CARGO_TARGET_DIR=work/slicec/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild --coverage
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for versions and output. Tests use the host allocator.
No captured execution. No new credit for serializer, allocator, tree
internals or exception data. Whole-component coverage remains unknown
and identity stays false. Next examine the slot 1 aggregate at 0x2f03390.
