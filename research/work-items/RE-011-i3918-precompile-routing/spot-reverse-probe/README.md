# RE-011 #3918 reverse index selection for 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Baseline 97297ce5a244182e1a21ba3eaa60e9a424496170. Independent Rust in
src/evm/src/precompiles.rs and controls in src/evm/tests/spot_dense.rs.

## Reproduce

At the packet commit from repository root, with the offline Cargo cache
and versions in offline.log, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-reverse-probe
bash "$q/replay.sh" >work/reverse.log && diff -u "$q/offline.log" work/reverse.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy this packet into the same location at the baseline
and redirect stdout of bash "$q/check.sh". The debug assertion fails.
No captured execution. Source digests in logs identify historical inputs.

## Evidence

Change types: non-ui
Test results: 37 EVM tests and 7168 caller comparisons each in debug and release. Initial make verify passed. Catalogue check failed on shared README.md drift.
Proof of change: before.log has 4096 mismatches. Both builds in offline.log have zero. The same input stream exercises decoded books and context books for direct zero and encoded 100000030.
Runtime logs: offline.log includes VA disassembly, original bytes, FDE boundaries, versions and fixture digest. No normalization or generated target code.

## Observations and inference

At 0x3c11639 the caller passes state+0x90/+0x98 values and token to
0x47172c0, then state+0x58, hash and key pointer to 0x3ed2180.
0x3c08802 checks stored identity via this same probe. 0x3c069ee
independently probes the peer for conversion. The write at 0x45928c0
consumes one qword. The constants, rotations, byte count and final
xor imply SipHash-1-3. vectors.py reads the constants and checks the
rotation sequences including cancellation in the last xor. See also
RE-002-node115-indexmap-hash-calls-link for dependency attribution.

The complete probe [0x3ed2180,0x3ed2274) compares hash bits 57..63
against 16 contiguous bytes at ctrl+(hash & mask). Trailing-zero
selection and clearing the lowest set bit visit matching lanes in
order. Each wrapped bucket reads an index backwards from ctrl.
An out-of-range index branches to 0x3ed2254. Row stride is 24 and
the key is at +8. On success the caller reads +16. Only exhausted
groups test for 0xff. Otherwise add successive multiples of 16.
This explains why the same dense rows can give different results.

## Comparison limits

Each of 256 synthetic seed pairs covers a hit, changed tag, missing
peer, bad first index, wrong key before a wrapped candidate, two groups
without empty lanes, and an exaggerated row count. The latter cases
stress selected reads and do not assert valid table construction.
Local 50 and paired 27 follow the two books in ../spot-pair-selected-rows
and ../spot-paired-price. Missing reverse identity rejects the encoded
request. A missing peer permits local fallback. Missing bytes and native
bounds failures project to None. Invalid masks and full probe cycles are
adapter guards. Both index fields zero preserve legacy dense projections.
No placement or gate claim. The probe is already registered as dependency
code. Next resolve 0x3ed2280 pair selection and its caller handoffs.
