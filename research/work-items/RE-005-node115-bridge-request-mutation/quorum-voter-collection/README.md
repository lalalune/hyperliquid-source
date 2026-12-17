# RE-005 #3917 collecting finalized withdrawal voter keys

Bridge allocation, shared rust-alloc dependency. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base eb244ff2c9485b5d614876c8dacfecece1245883.

## Reproduce

Run at repository root using rustc 1.95.0, GNU readelf and Python
(versions in offline.log). The two offline allocator builds were reused.

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/quorum-voter-collection
v=work/voters3917
mkdir -p "$v"
bash "$q/../finished-bulk-placement/build.sh" work/i3917bulk work/i3917bulk2
bash "$q/build.sh" work/i3917bulk "$v/x"
bash "$q/build.sh" work/i3917bulk2 "$v/y"
python3 -B "$q/replay.py" "$v/x" "$v/y"
rustc +1.95.0 --edition=2021 -O --test "$q/voters.rs" -o "$v/tests"
"$v/tests" --nocapture
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: before this the quorum wrapper had a named call only.
  ELF VA 0x3687391 calls 0x451d640..0x451d7e7 before 0x36873a0 calls
  0x36c7f70. BTreeSet FromIterator for copied 32-byte keys reproduces
  the full first callee. The flat/tree iterator type is inferred.
- Test results: 387/423 raw, 423/423 after nine compiler relocations,
  zero masks. Two independent builds agree. One bit per byte flipped
  and rejected. 9196 synthetic ring and tree cases including duplicates,
  empty and wrapped spans. Tests exercise reconstructed code only.
- Runtime logs: offline.log gives FDEs, calls, source hashes and slot
  bindings. tests.log records behavior. bodies.json holds raw_hex and
  placed_hex compiler output. Register bodies[0].placed_hex offset 0
  as rust-alloc. Source hash covers sorted JSON input hashes.

## Implementation and comparison

Replay adapts finished-ring-collector. It checks the registered short and
long sort bodies and inner reserve against #115. Two different iterator
probes produced identical placed outer bytes but different symbol records,
so only identical sources are compared for reproducibility. Inner Vec
collection at 0x3dd9f10 remains unmatched (1093 vs 784 bytes). Other
exploratory iterators yielded 1092, 772 and 1174 bytes. No inner credit.

## Results and limitations

No claim of originating source type, allocator implementation, unwind
identity, full bridge equivalence or gate. Next resolve bulk_push at
0x354faf0, including the panic data and allocator references.
