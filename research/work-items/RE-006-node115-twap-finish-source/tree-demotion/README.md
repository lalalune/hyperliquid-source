# RE-006 #3915 orderbook tree demotion collectors

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Built on 40d214620b0d907d780e143e28e6148816698165 and compared on
42b6f635d3d1b854295d7a321bc7bc383d1ff460. The previous order-ring-miss
packet stopped at ring deletion. These two tree paths were unregistered.

## Reproduce

From repository root with cached locked packages and Python Capstone, use
a fresh ignored build directory. Only newly compiled objects are inspected.

```sh
p=research/work-items/RE-006-node115-twap-finish-source/tree-demotion
bash "$p/build.sh" work/3915build
python3 "$p/check.py" work/3915build >work/demotion.log
diff -u "$p/compare.log" work/demotion.log
```

## Evidence

Change types: non-ui
Test results: Both offline ThinLTO builds produced identical section contents and
relocation rows. make verify catalogue-check passed on 42b6f635d after a stale
shared README failure on 40d214620. No shared files changed here.
Runtime logs: compare.log contains build identities, section and placed hex,
ELF virtual addresses, readelf FDE checks, dynamic targets and caller instructions.
Proof of change: 0x4ddfc97 and 0x4dde6b7 reach distinct complete collectors
[0x5b91300,0x5b91651) and [0x5b80b40,0x5b80e91). Both callers compare the
storage tag against the high bit and length unsigned below 32. They install a
zero head and the collected length. The inferred operation is conversion of
ordered tree contents to ring storage. The Rust harness uses a u64 key and
104-byte layout representative with a two-state byte at +34. Field names,
types and allocator version in the original source remain unknown.

## Implementation and comparison

Propose both as rust-alloc dependency windows. One rustc 1.95.0
SpecFromIterNested::from_iter section places independently at both addresses.
The pinned tikv-jemallocator models the observed malloc and sized deallocation
calls. Each unlinked comparison has 48 differing bytes, each placed comparison
has zero. All 14 per-body PLT32 and GOTPCREL records use S + A - P with
A = -4 and S the direct address or slot. No masks. The comparator checks
registered helper names, dynamic relative pointers and the unwind PLT import.
All 1,698 individual byte flips and 28 redirected edges fail equality.

## Results and limitations

Two of two selected FDE bodies match after placement. No caller identity,
exception table, transitive helper closure, whole ELF or progress gate claim.
Next establish insertion promotion and test both size transitions.
