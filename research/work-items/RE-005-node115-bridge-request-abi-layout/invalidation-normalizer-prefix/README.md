# RE-005 #3917 Bridge partial normalization cleanup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e. Independent MIT Rust in
src/node115-bridge-request-abi/src/invalidation.rs. Previously unwind_layout
required all three descriptors. unwind_normalization handles the earlier
partly initialized vector for one tag-seven conversion frame.

## Reproduce

Repository root, Python 3.12 assertions enabled, rustc 1.95.0 default linker.
Only rebuilt Rust runs natively. The RE-011 interpreter uses synthetic memory.
The LSDA reader and harness setup follow sibling invalidation-layout-unwind.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-normalizer-prefix
bash "$d/run.sh" >work/mbtrial
cmp work/mbtrial "$d/offline.log"
sha256sum -c "$d/MANIFEST.sha256"
for opt in '' --release; do
  cargo +1.95.0 test --locked --offline --manifest-path src/node115-bridge-request-abi/Cargo.toml $opt
done
~~~

## Evidence

Change types: non-ui
Test results: Identical replays. [21 crate tests per profile](regression.txt). Base make doctor and make verify passed. Base make catalogue-check reported stale research/catalogue/components.json.
Proof of change: Both optimization levels matched 18 outer and 59 child failure traces including every child index for lengths 0,1,2,7,17,32.
Runtime logs: [Input hashes, FDE bytes, LSDA, visits and releases](offline.log).

ELF VA 0x44e6cfd via 0x64e0140 reaches 0x169e350. Calls at
0x169e371 and 0x169ddac enter 0x169c190. At 0x169c216 substitute
the LSDA cleanup destination 0x169c28f for conversion with a synthetic
exception in RAX. RBP counts only completed 32-byte copies at 0x169c230.
0x169c292 stores that prefix length at stack +16. 0x169c7f9 reads
each tag in order, recursing on mask 5 at 0x169c804. 0x169c813 scales
capacity by 32 for release via 0x64df4a0. Verify exception at 0x169c2a2.

Rows give base, child, count, failed field (3 for child), index,
then v addresses and f address/bytes. Compare exactly. Halving release
scale, removing the array bit and zeroing the visit stride all diverge.
No observed runtime panic claimed. Stop at the first resume per frame.
Combined unwinder, allocator, compiled identity and whole ELF remain open.
No registration or gate. Next reconstruct the raw token length conversions.
