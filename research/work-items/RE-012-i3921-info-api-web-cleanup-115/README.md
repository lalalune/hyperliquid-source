# RE-012 / #3921 · Boxed web response and direct cleanup inventory

Info API Slice C, bx_wcpz3wf6_agent-1. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9104f2794d before rebase onto 432db8c937. All addresses
are ELF VAs. Scope covers this packet, fp-info-api, evidence pins
and generated catalogue outputs. The Rust layouts build on this
repository's collection and subaccount drop packets. No captured
code runs.

## Which allocation does slot 1 release?

At 0x2f010de the dispatcher loads a pointer from response +8.
It passes that pointer in RSI to 0x2efce50 and in RDI to 0x2f03390
after the wrapper returns. The landing pad also calls 0x2f03390.
The latter frees 0x248 bytes at the original pointer on both return
and unwind. A Rust function consuming Box<Content> reproduces the
instruction stream. Taking the address of a Box field for drop_in_place
instead changes bytes +15, +16 and +19 in an equal-length body. This
control reproduces the extra pointer load. A by-value function models
the observed calling convention. The original source spelling is unknown.

| Newly registered FDE | Role | Bytes | Raw differences | Relocations | Other differences |
|---|---|---:|---:|---:|---:|
| 0x2f03390..0x2f038a3 | Box release | 1,299 | 106 | 31 | 0 |
| 0x2f03f70..0x2f04118 | Spot state | 424 | 50 | 14 | 0 |
| 0x2f03d80..0x2f03f64 | TWAP states | 484 | 20 | 6 | 0 |

The wrapper calls 0x2f13180. Its field arguments explain the offsets
used by the release loop. These rows are listed in destruction order.

| Offset | Serializer field | Ownership evidence |
|---:|---|---|
| 0xb8 | clearinghouseState | 144-byte positions with coin at +32 |
| 0x128 | leadingVaults | 48-byte rows with name at +0 |
| 0x140 | openOrders | 168-byte recursive order rows |
| 0x158 | meta | Normal and cleanup calls to 0x2f02b70, shared with slot 3 |
| 0x198 | assetCtxs | Capacity scaled by 120 |
| 0x1c8 | twapStates | 128-byte pairs or a tree with 120-byte values |
| 0x10 | spotState | Normal and cleanup calls to 0x2f03f70, shared with slot 9 |
| 0x1b0 | spotAssetCtxs | 88-byte rows with coin at +16 |
| 0x200 | perpsAtOpenInterestCap | String tree, iterator 0x2f0ac40 |

The serializer follows twapStates through 0x2f15e00 and 0x2ebe9d0
to 0x2eb29b0. It advances 128 bytes per contiguous pair and calls
0x2ed8740 on the value at +8. The latter passes +16 for coin.
The inline and out-of-line destructors use capacity at pair +24.
The tree path calls 0x2f08ea0 twice in each body and indexes by
120. The TWAP loop is inlined on the normal path. An exception in
orders or metadata reaches the call to 0x2f03d80 at release +0x4c5.
The verifier decodes all twelve selected release call sites in the
LSDA, including the five nested calls selecting pad +0x4f2.
The numeric words, unowned fields and original type declarations
remain layout models.

## Distinguishing the two spot destructors

The [subaccount packet](../RE-012-i3921-info-api-subaccount-drops-115/README.md)
correctly rejects 0x2f03f70 for its Spot instantiation. Here the
independently compiled WebSpot is reached at release +0x2d5 and
+0x4d3. Slot 9 also uses this exact FDE, and its wrapper 0x2efe550
calls the spot serializer 0x2f0eb30 directly. The two cleanup calls
in WebSpot bind to the local Option<WebAmounts> definition. Its full
57 bytes match 0x2f02700 outside two operands targeting sdallocx
and the tree destructor 0x2f0d7c0. Substituting 0x2ee9c30 for
WebSpot must fail even with a fresh binding map. Its two equivalent
instruction sites select 0x2ee7500. Neither optional helper receives
new credit. No cross-packet substitution of the two spot bodies.

## Direct response inventory

The dispatcher at 0x2f00c30 has 55 slots and 53 distinct wrappers.
34 distinct direct drops pair a normal call with the same destination
on the exception path. records.json retains all 34 pairs. After
registration, the catalogue covers their 6,973 bytes as follows.

| Catalogue allocation | Raw equal | Relocation only | Unmatched |
|---|---:|---:|---:|
| Info API | 0 | 12 / 3,336 B | 0 |
| Foundation | 0 | 2 / 561 B | 0 |
| Dependencies | 6 / 797 B | 13 / 2,187 B | 1 / 92 B |

These are catalogue classifications. No new equivalence is inferred
for another packet's masks or placed operands. This is a bounded
direct-call inventory. It excludes inline-only cleanup, transitive
calls and unresolved component ownership.

The existing slot 12 comparison at 0x2f02e20 has non-relocation
differences at +27 and +72. Those are both element strides.
The wrapper 0x2efc340 calls 0x2ead460, which calls 0x2f15790 on
the first and later orders. The 168-byte OpenOrders row model
reproduces the 92-byte body with 16 raw differences in four
relocations. Both OpenOrders and Release bind to the same vector
loop 0x2eea880, whose two calls bind to 0x2ee7a10. That recursive
row frees coin, triggerCondition, children and orderType at offsets
0, 24, 48 and 72. Its serializer uses these same fields.
The existing candidate remains in its original dependency shard.
The new comparison and the five other helper comparisons in this
packet receive no additional window credit.

## Evidence

Run from the root with pyelftools and Capstone. The verifier reuses
the sibling settlement-drops packet's #115 dispatcher, LSDA decoder,
ELF readers and compiler flags. The coverage option reads the current
generated catalogue. Tests use the host allocator. The comparison
uses unlinked rustc object sections only.

```sh
d=research/work-items/RE-012-i3921-info-api-web-cleanup-115
CARGO_TARGET_DIR=work/c6/tests cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py" --rebuild --coverage
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

See offline.log for commands, versions and controls. Two builds must
agree with the unmodified sections in bodies.bin. records.json retains
raw bytes, difference offsets, FDEs, relocation entries, call edges and
symbol bindings. Only zero-initialized four-byte PLT32 direct branches
and GOTPCREL references with addend -4 qualify. Every destination is
decoded and checked bijectively, including the two iterator symbols.
The verifier checks the deallocation and cleanup panic slots and the
_Unwind_Resume import. No placed operands or literal or jump-table
references in the compared bodies. The verifier rejects an instruction
change and each redirected operand separately. Widening the TWAP
row, token balance and agent fields produces 1,334, 440 and 503 bytes
for the three new functions respectively.

No gate change. The tree and iterator internals, allocator, complete
exception metadata, handler behavior, data and vtable identity remain
outside the claim. A next step is to check the inline-only cleanup
arms against the same ownership layouts.
