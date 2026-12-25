# RE-008 #3926 — Where does the checked membership total originate?

Consensus on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9eb994f721088a61c26570109c3c3669659c1c04. Static linked observation
and independent Rust reconstruction. The original iterator expression
is unknown.

## Reproduce from root

Use the toolchain in build.log (rustc 1.95.0, LLVM 22.1.2, Python 3.12.3,
pyelftools 0.33). The optional old-build control needs the base commit.

```sh
d=research/work-items/RE-008-node115-stake-count-gate
bash "$d/member-sum-location/before.sh"
bash "$d/member-map-iterator-2387b20/run.sh"
python3 "$d/member-sum-location/overflow.py"
```

## Evidence and implementation

The previous explicit addition located the failure in member_map.rs
17:9 (before.log). In src/node115-stake-count-gate/member_map.rs a
from_fn iterator preserves the local 20-byte key copy and sums u64
indicators. A direct keys().map(|&key| members.contains(&key) as u64).sum()
trial yielded only 492 bytes, and keys().copied().map with a by-value
closure yielded 512. The retained variant matches the 511-byte predicate
and 534-byte iterator FDEs in two identical objects. See build.log for
source hash, raw bytes, ten four-byte relocation offsets and two passing
test builds including strict ties and exhausted traversal. Raw 1005/1045,
all 1005 unmasked bytes equal. Standalone rustc, no Cargo changes.

See ../native/2738a80.objdump and trace.log. Both checked additions at
ELF VAs 0x2738b22 and 0x2738bfe reach 0x2738c72 on carry. The linked
location matches all 24 bytes at 0x643b488 and the relocated 85-byte
path at 0x43dae7, accum.rs 204:1. Both builds feed the same 28-byte
diagnostic to panic_fmt. The helper at 0x1681da0..0x1681db9 matches
17/25 raw and 17/17 outside RIP displacements at decimal 10 and 21.
Both destinations were followed, including the formatter already checked
in the iterator trace. All 137 individual low-bit mutations of record,
path and message failed equality.

## Limits

Valid distinct keys bound the count by the map length. This is static
failure-path evidence only. No captured execution, handler or unwind
identity. Attach to the 0x2738a80 proposal without duplicate credit for
the registered core helper or iterator. No full gate. Next compare
the two linked conversion vectors and the memcmp import.
