# RE-002 #3929 · parking_lot_core in the #115 mutex slow path

Can the two bucket acquisitions inside the still unmatched mutex caller be
distinguished and tied to a licensed build? Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Addresses are
unrebased ELF VAs. Candidate offsets are relative to RawMutex::lock_slow.

## Evidence

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree with
the sole vendor path at file offset 0x44f8af (full path starts at
0x44f892). Its 24 RELATIVE-backed location records carry 14 distinct
line/column pairs. Four are checked against the compiled caller's own
source relocations in [offline.log](offline.log). The remainder are
counted and checked only for source extent. Neither the vendor spelling
nor this subset excludes a local patch. No private fork, exact historical
version, feature graph or build flags can be established here.

The [prior comparison](../RE-002-node115-parking-lot-link/linked-comparison.json)
reported a 1,709-byte candidate against 1,693 target bytes. The verifier
rechecks the negative's body digest, the indexed pcrel32 FDE at 0x13c5f60
and six prior GOT assignments against .rela.dyn. A separate release build
produces 1,641 bytes against the same [0x5bb59d0,0x5bb606d) body.
An exploratory single-CGU build gave 1,342 bytes with a separate 421-byte
lock_bucket_checked helper. A whole Tokio rebuild lacked cached mio.
The focused build uses the Linux package pins from the Tokio probe lock,
parking_lot 0.12.5 and parking_lot_core 0.9.12 (MIT OR Apache-2.0).
The [0.12.3 evidence](../RE-002-node115-percent-parking-link/README.md)
for RwLock remains independent. Cargo.lock is the isolated probe lock.
No upstream source is redistributed.

| Target range, exclusive end | Source offsets | Paired instructions | Paired branches | Identical instruction bytes |
|---|---|---:|---:|---:|
| 0x5bb5aa0..0x5bb5b42 | 0xd0..0x17e | 43 | 11 | 96 |
| 0x5bb5e30..0x5bb5f0a | 0x390..0x45e | 48 | 11 | 94 |

The first path spills the product of the mutex address and
0x9e3779b97f4a7c15. The second reloads and multiplies the current key.
Both subtract the table's u32 at +24 from 64, branch on borrow to
0x5bb6022, reject shifts >=64 at 0x5bb6013 and check the index against
the length at +8 before scaling by 64. The first bounds failure uses
363:23 via a saved pointer. The second selects 390:23 at 0x5bb6031.
Both join at 0x5bb603d. The two hash guards use 352:45 and 352:5.
The inferred panic names come from object relocations.

Both loops call create_hashtable, WordLock::lock_slow and unlock_slow
through the prior slots. The first accepts table equality at 0x5bb5af2.
The second branches to the same release at 0x5bb5e30 on either table
change (0x5bb5ec2) or key change (0x5bb5ed3). This supports the source
distinction between lock_bucket and lock_bucket_checked after requeue.

## Comparison limits

Capstone decodes both bodies completely. Within the slices compare opcodes
and operands, map direct branches to paired instructions or specified exits,
and check GOT calls by object symbol and target slot. Map the first product
spill +0x38 to +0x50 and the second key pointer +0x10 to +8. Swap rbp/r12
in the second loop. Account separately for the value 1 loaded into edx
before each source CAS, hoisted into ebp in the first target path and moved
earlier in the second. Reorder the cold create block and check the target's
duplicated reload and reversed null branch after slow unlock separately.
The byte column counts only whole identical instruction encodings among
pairs. No linked image, complete dataflow proof, TLS, unwind cleanup,
panic implementation or whole caller match is claimed. No registerable
full window or gate change. Next compare the TLS fallback and stack layout
under the older wrapper pin. The two controls flip displacement bits in
copies of the real key retry and slow lock call after digest validation.

## Offline replay

From repository root with cached Linux crates and versions in the log,
run the following. The script builds only a dependency probe under work/
with two jobs, default release CGUs, overflow checks and saved objects.
No node or probe execution.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-parking-lot-core-proof
bash "$p/replay.sh" > work/pl-replay.log
diff -u "$p/offline.log" work/pl-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
