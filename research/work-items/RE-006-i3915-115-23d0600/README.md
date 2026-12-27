# RE-006 #3915 · Spot cancellation’s second owner lookup

Orderbook, base 3a2ab957b183a2955a8848616ff36a956d078d9c. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only cancel_spot is measured. The [live window](../../byte-windows/ob-unlinks.json)
and [prior experiment](../RE-006-i3915-unlinks/README.md) remain unchanged.
The latter reported 9,163 bytes for an excluded explicit match.

## Reproduce

From repository root, with installed Rust 1.95.0 and x86_64-unknown-linux-gnu
standard library. Tested on macOS arm64, LLVM 22.1.2, Python 3.12.14,
Capstone 5.0.7 and pyelftools 0.33. No Cargo, network or executable output.

```sh
p=research/work-items/RE-006-i3915-115-23d0600
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I -B "$p/replay.py" | diff -u "$p/offline.log" -
```

[Replay](replay.py) hashes the Rust inputs including the prior lockfile,
builds the same three vendored libraries with the prior IndexMap inline
hints in scratch and compiles the MIT unlinks projection to objects.
[owner.rs](owner.rs) replaces just the second lookup through the if
condition in the temporary source. The non-spot specialization retains
or_default. LLVM inline threshold changes from 400 to 150 for this build.
The two changes are evaluated together. No original compiler flag is inferred.

## Evidence

[Offline comparison](offline.log) includes full-symbol hashes and the
focused disassembly. The direct call at ELF VA 0x23ce383 reaches
0x23d0600..0x23d278a (file offset 0x23cf600). FDE 0x1107718 references
CIE 0x103d604. The replay rechecks the recorded PC-relative range and
decodes the full FDE and both complete Rust symbols.

| Body | Bytes | Instructions | Calls | Object RELA |
| --- | ---: | ---: | ---: | ---: |
| #115 | 8586 | 1709 | 88 | — |
| Registered Rust reproduced byte for byte | 8500 | 1724 | 87 | 98 |
| Spot match at threshold 150 | 8547 | 1702 | 85 | 98 |

Both builds remain extent mismatches for one target. Zero equal or normalized
windows, no masks, placement or aligned-byte score. The absolute size gap
falls from 86 to 39 bytes. The call count gap grows from one to three.

The first entry/default pair at 0x23d14a4/0x23d14ac remains out of line.
At 0x23d207a the target calls 0x2db8ce0 again. The original Rust emits
a second or_default relocation. The new Rust emits separate BTree vacant
insert_entry and VecDeque insert_mut references at call offsets 0x1ba5 and
0x1c7a, corresponding to 0x23d2183 → 0x26dbf50 and 0x23d2258 → 0x24b9f40.
Roles follow the existing fp-foundation and dep-rust-alloc-01 shards.
The object calls have zero displacement before linking. The PLT32 records
identify their actual symbols. Both paths have the same six ordered branches
between the second lookup and final insertion. The zero branch at 0x23d2118
skips the tree call to reach the ring arm, as does Rust +0x1b3a. The replay
checks branch direction, destination ordering and three block boundaries.
It rejects the original shape, swapped roles and a flipped JE condition.

## Limits and discarded builds

The branch structure supports the two storage cases of the existing Orders
projection. No proof of dynamic vacancy or original types follows. Prior
fixtures always found the second entry occupied. Stack locations differ
(+0x590 versus +0x530 at the tag comparison). The other calls, helper
bodies, data, vtables, unwinding, relocation closure and whole ELF remain
unverified. No gate or registration requested. Next isolate the out-of-line
vector clone at 0x23d1eed and compare its argument passing.

Exploratory spot match sizes by threshold are retained below. Adapter means
the allocator prefix from RE-002-node115-alloc-ring-row-units/probe.rs.
The last variant additionally outlined cloning the resting builder vector.
These were discarded, outside the selected two-build replay.

| Variant | Threshold → bytes |
| --- | --- |
| Match | 100 → 6834, 155 → 8547, 160 → 8787, 200 → 8763, 300 → 9012, 400 → 9202 |
| Match with adapter | 140 → 7995, 150 → 8529, 160 → 8753, 170 → 8481, 180 and 200 → 8686, 230 → 8953, 260 → 9018, 300 → 8958, 325 → 9147 |
| Adapter and outlined clone | 150 → 8479, 160 → 8719, 180 → 8755, 230 → 8901, 300 → 8884 |

At 400, or_insert_with(Orders::default) alone retained the original
8,500-byte body hash. A scratch build with a misplaced relative module
path failed before compilation. Replay copies l1_map.rs beside peer.rs.
