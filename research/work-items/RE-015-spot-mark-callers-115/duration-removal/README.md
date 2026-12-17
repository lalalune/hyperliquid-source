# RE-015 #3909 • Duration reset, removal and tree conversion

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 249842554c5cb6020661f3f783bd1fd110729f25. Independent MIT Rust,
sysroot alloc MIT OR Apache-2.0. Existing codec Cargo.lock unchanged.

## Evidence

Change types: non-ui

Proof of change: RE-001-node115-oracle-entry-lifecycle modeled selected
flat scalar resets and explicitly excluded conversion. The codec could
only write preexisting storage. DurationEntries now removes valid scalar
and pair keys in both backings and writes the resulting field.

ELF VAs, exclusive ends. The direct E8/E9 scan finds three removal calls
at 0x366eb77, 0x366fae6 and 0x38bac82. The first two add 0x78 to R14
and pass the key by address in RDX. No extra field attribution for the third.
All three enter 0x3ce7650..0x3ce793b. Subtracting the first word from zero
overflows only for INT64_MIN. That branch calls 0x3902270..0x39023e0
with the map at +8. Missing root and unsuccessful 0x35bf930 search both
return zero at 0x3902387. Success calls 0x35bb810, decrements length
at +16 and returns the 32-byte payload after a presence word. The caller
reloads owner+24 at 0x3ce767c independent of the result. With sentinel
intact, unsigned JA at 0x3ce77be skips conversion only above 31.
This includes the 32 to 31 transition and a miss on a small tree.

At 0x3ce77cc the old root and then length are cleared, staging an owning
iterator. Both 0x3ce7844 and entry-side 0x3cc8483 call the same
0x3dac1e0..0x3dac4d1. It allocates count times 48, calls 0x39109c0,
loads key bytes at node+0x160+16*i and value at node+32*i, advances
the destination by 48 and returns the vector triple. At 0x3ce78d6 the
caller installs capacity, pointer, zero head and length. In-order output
is inferred from BTree traversal and the sorted search invariant in
duration-tree and duration-search. Flat miss after 0x45511c0 returns
immediately. Hits select the shorter side for 0x457b890 and decrement
length. Rust uses VecDeque for logical effects only.

## Reproduce

Root with work/ present, Python 3.12.3, Capstone 5.0.7 detail, GNU objdump
2.42 and rustc 1.95.0. Static inputs only. Replay runs independent probes.

```sh
p=research/work-items/RE-015-spot-mark-callers-115
m=src/node115-spot-mark-codec/Cargo.toml
cargo fmt --manifest-path "$m" --check
cargo test --manifest-path "$m" --offline --locked
cargo clippy --manifest-path "$m" --offline --locked --all-targets -- -D warnings
rustfmt --edition 2021 --check "$p/duration-removal/"{collect,probe}.rs
for d in duration-removal duration-tree-wire duration-ring duration-wire; do
  python3 -B "$p/$d/replay.py" | cmp - "$p/$d/offline.log" || exit 1
done
(cd "$p/duration-removal" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: tests.log and offline.log include selected caller slices,
three complete target bodies, FDE hashes, build symbols, relocations,
compiler hex and differential samples. Earlier ring and tree-wire logs
changed only at the source hash after replay.

## Implementation and comparison

Test results: 12 Cargo tests passed. Two rustc --edition=2021 -O probe
builds agree with the static model on all 6633 cases (7,231,782 bytes).
Every position plus a miss for sizes 0..65, tree, contiguous and wrapped
deque. Compare backing and removed index (probe annotations) followed by
compact mpcg entries. Flips of backing, returned index and final wire byte
rejected 19,899 times. Input rows are unique, sorted and valid. No claims
about malformed storage, allocator behavior, inactive bytes or unwinding.

Separate collect.rs models layout with opaque four-word values. Two
--crate-type=lib -O --edition=2021 --emit=obj -Ccodegen-units=16
-Cllvm-args=-inline-threshold=250 builds produce 769-byte SpecFromIterNested
versus 753 target bytes. Retain as a negative candidate only. No padding,
masks, placement, new matching registration or gate. Helper identity and
indirect calls remain open. Next check the entry-side promotion condition
at 0x3cc851c against successful and missing keys.
