# RE-011 #3918 Book fallback for 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 593b0f0eb84d180e4c1f5194af94517d2edc3015. What price reaches
the EVM when 0x3c11570 takes its ordinary book branch?

## Reproduce

Run from the repository root at this packet revision on Linux x86-64.
Versions in offline.log, unchanged src/evm/Cargo.lock, default debug
and release profiles. Only the independent implementation runs.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-book-median
bash "$q/replay.sh" >/tmp/book.log && diff -u "$q/offline.log" /tmp/book.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 17 tests and 32768/32768 static comparisons per build, including i64::MIN and u64::MAX. Changing the first expected word from zero to one fails both runs as intended.
Proof of change: The 15-test baseline in ../spot-read-0808 accepted an arbitrary resolved price. SpotBook::fallback_price in src/evm/src/precompiles.rs now computes it directly from two signed first keys and the stored word. src/evm/tests/spot_book.rs verifies an encoded read through reverse lookup and ABI output.
Runtime logs: offline.log includes raw bytes with ELF VAs, FDE bounds (exclusive end), relocations, commands, vector hash and checks.

The callback at 0x38e387a calls 0x3c11570 via 0x64e4e90.
0x3c1184d checks the index and selects a 288-byte record. The call at
0x3c11862 uses 0x64e9558 relocated to 0x38d2790. This connects the EVM
path to the price rule also observed by RE-010-node115-exchange-spot-orders.
At +0xa8 and +0xc8, 0x46df360 obtains the first entries and neg/cmovs
produces unsigned magnitudes, or zero on absence. 0x3dc44c0 skips
zero qwords on both scans. 0x38d280b appends +0x108 unconditionally.
Last price is an inferred name. 0x452aec0 sorts unsigned for these
lengths, selects the middle for odd counts and computes the floor of
the mean via AND plus half XOR for two. Zero selects +0x108 again at
0x38d2844. The Python trace uses those operations. Rust uses midpoint
and clamping. A lone 10001 with stored zero yields 5000.

## Limitations

Static logical snapshots only. No native container traversal, allocation
failure, unwind equivalence, large sort, compiled comparisons, masks,
registrations or gate claims. Next resolve which tokens take this
fallback versus the paired path at 0x3c11730.
