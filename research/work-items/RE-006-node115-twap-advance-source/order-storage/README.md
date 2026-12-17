# RE-006 #3915 per-user TWAP storage transitions

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a9b8bf778d7728ff2b9dae6e297682a410db9993.
Question: when does the order map switch between a sorted ring and a tree?

## Reproduce

From checkout root with rustc 1.95.0, locked offline crates and Python
Capstone. Versions and static input hashes appear in target.log and the
parent manifest. Only reconstructed Rust tests execute.

```sh
p=research/work-items/RE-006-node115-twap-advance-source/order-storage
python3 "$p/check.py" >work/orders.log
diff -u "$p/target.log" work/orders.log
bash "$p/test.sh"
bash "$p/mutations.sh"
sha256sum -c "$p/../MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: 9 tracker tests each in debug and release, 22 orderbook tests,
tracker Clippy and formatting, prior static verifier, 6,000 calendar vectors,
make verify catalogue-check and parent manifest replay passed.
Runtime logs: tests.log, mutations.log and target.log. Static ranges are ELF
VAs. The checker verifies eight FDE extents and decodes each complete range,
printing selected instructions and checking 62 operands with individual
corruption controls. Each of two independently compiled off-by-one variants
fails the boundary test in a temporary copy.
Proof of change: The base Tracker always used a nested BTreeMap. The new
src/node115-twap-advance/orders.rs implements both storage forms in UserOrders.
Tracker.users now exposes this type. Existing repository consumers build and
pass. External consumers relying on the previous concrete inner map or its
other methods would need adaptation.

## Observations and interpretation

Calls at 0x5a10ad0 and 0x5a10d70 enter 0x4dd1790 and 0x4dd7800.
Both test for a small tree before insertion. At offsets +0x1a4 through
+0x1be, the nonzero search result from 0x57f36b0 combines with unsigned
length >=64. Only this conjunction takes the conversion path through
0x516eb70 or 0x515c7b0. The tag store and subsequent tree search follow.
The alternate path inserts via 0x57e9850 or 0x57eadd0 on a miss. Both
reach 0x580c850. A hit addresses head plus index modulo capacity at stride
112, skips the key and exchanges the 104-byte payload with the caller.
The two removal FDEs at 0x4ddfa30 and 0x4dde450 compare post-take length
against 32 and use unsigned below. See RE-006-node115-twap-finish-source
packets order-ring-miss and tree-demotion for the search and collectors.

## Implementation and limitations

UserOrders maintains a private invariant that trees contain at least 32
entries, so the initial small-tree test is redundant on reachable insertions.
The model starts with an empty ring and has no native deserializer. Tests
cover replacement at 64, promotion at 65, a miss at 32, demotion at 31,
unsigned extrema and 16 cycles of split storage against the former map model.
Logical Order stays a projection. No 104-byte payload identity, native ABI,
allocation failure behavior, compiled caller match, normalization, full
component or gate claim. Next compare the two promotion builders including
their 112-byte input collection and bulk tree construction calls.
