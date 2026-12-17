# RE-010 #3924 · Address tree entry and registration rejection

Action-dispatch, Linux x86-64 node #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4bc6dabc5d65cdedc6cb415478909a543800842a rejected a tree snapshot
as InvalidLayout. Independent Rust in src/node115-referral-code/index.rs
now predicts membership and representation before insertion and feeds
registration_reply. The positional referrer API remains deque-only.

## Evidence

offline.log records complete readelf FDE and Capstone bytes for ELF VA
[0x3ccb770,0x3ccbba4) and selected registration caller instructions.
NEG overflow identifies the high-bit-only tag. Below 32 entries the
helper calls 0x3dacee0 and installs a zero-head deque before searching.
A deque miss above 63 takes the conversion arm ending at 0x3ccb9fc.
At 0x3ccba15 root and height are +8/+16. Each node scans u16(+0x456)
keys from +0x378 via relocated memcmp of 20 bytes. Greater query advances,
equality sets one even at internal levels. Otherwise remaining height
selects child +0x458+8*i or leaf vacancy. The caller rejects with 0xa8.

## Reproduce

From root with Python 3.12.3, versions in offline.log, existing Cargo.lock.
Shared address-index and volume-deque scripts check target and FDEs and
compile only independent Rust via rustc --edition=2021 -O.

~~~sh
p=research/work-items/RE-010-node115-referral-code-source
for k in address-tree address-index code-index volume-tree volume-deque; do python3 "$p/$k/replay.py" | diff - "$p/$k/offline.log"; done
cargo test --locked --offline --manifest-path src/node115-referral-code/Cargo.toml
sha256sum -c "$p/address-tree/MANIFEST.sha256"
~~~

## Results and limitations

10,140/10,140 matches against flat odd-key membership and decoded
thresholds, 77 two-level shapes plus five deque lengths. All 36 instruction
mutations detected, 12 tests passed (tests.log omits checkout prefix).
Earlier logs reproduced before refreshing address-index live source hash.
Assumes valid unique sorted keys and membership-preserving conversion.
Snapshot errors are local. No conversion writes, allocator or cleanup
equivalence, captured execution, compiled comparisons, masks or gate.
Next resolve the String tree entry at 0x3cca12d.
