# RE-010 #3924 · RegisterReferrer String tree

Action-dispatch Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At base 14446d48a93ed3952ba47dfa780469a9e1fc1ef2 a visited code tree
returned InvalidLayout. Independent Rust in src/node115-referral-code/index.rs
now resolves the second index after the volume and referrer gates.

## Evidence

offline.log covers the full entry FDE at ELF VA [0x3cc9c90,0x3cca3a2)
and registration from 0x3c1961a through the 0xa7 branch. Like the
address index, NEG overflow plus count below 32 triggers conversion
(0x3cc9d53), while a deque miss above 63 reaches 0x38825b0.
At 0x3cca160 keys start at node+8, stride 24, count u16 at +0x1ee.
memcmp via 0x64dfb50 compares only the shorter length, retaining
query length minus key length on equal prefixes. A larger query
continues. Otherwise a miss descends via +0x1f0+8*i until height
underflows. Equality at any level produces 2^63+1 at 0x3cca276,
the discriminant tested at 0x3c196f5. A normal vacant String carries
its capacity instead. The shared lookup predicts representation and
membership, leaving physical entry writes outside this comparison.

## Reproduce from root

Python 3.12.3, Capstone, rustc and readelf versions in offline.log.
Sibling address-index and volume-deque checks bind target, FDEs,
relocation and rustc --edition=2021 -O. Existing Cargo.lock.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in code-tree address-tree address-index code-index volume-tree volume-deque; do python3 "$p/$k/replay.py" | diff - "$p/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$p/code-tree/MANIFEST.sha256"
sha256sum -c "$p/address-index/MANIFEST.sha256"
~~~

## Results and limitations

6,445/6,445 lookups and 19,335/19,335 replies agree with flat prefix
comparison and decoded thresholds and errors. Includes 78 two-level tree
shapes (31 and 32 entries included), 63/64 deques, embedded zeros,
multibyte keys and competing rejections. All 48 mutated instruction
controls rejected. 13 tests passed including missing and truncated
payloads (tests.log omits checkout prefix). Earlier logs reproduced
before updating the live index.rs hash. Assumes sorted unique snapshots,
valid String storage and membership-preserving conversion. No captured
execution, physical conversion, allocator, panic, byte identity, masks
or gate claimed. Next resolve the accepted entry writes after 0x3c19707.
