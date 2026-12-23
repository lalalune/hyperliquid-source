# RE-010 #3925 · Subaccount settings inheritance

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 453fee8003bb824dc11103bd1b2238a721dc0236. MIT.

## Reproduce

From repository root with Python 3.12.3, binutils 2.42 and rustc 1.95.0.
Only standalone std Rust runs natively. Two optimized builds must agree.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-write
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Previous handoff](../caller-handoff/README.md) supplied only equal zeros.
[Static replay](check.py) starts after the second lookup in handler FDE
[0x285c7e0,0x285d19b), ELF VAs. Child is case 0 from that packet.
[Offline output](offline.log) records FDEs, actor and child inputs
(120 bytes each), resulting 128-byte row and raw instructions.

* 0x285cc57 checks +112 then +0 through +32 as doubles. At 0x285cd0b
  both zero u32 tags at +104 skip +40 through +96. One zero alone
  differs. Two nonzero tags must match exactly and all eight remaining
  doubles must compare equal. Unordered values differ even with identical
  bits. Signed zeros compare equal. Bytes +108..111 do not decide.
* On mismatch 0x285cf2f passes the child with state+0x8c0/+0x8c8
  words. 0x285cf5e uses table +0x8a0 and a predicate referencing
  that child and the pair at +0x890. At 0x285cfab the argument starts
  with table, state+0x888, hash and the 20-byte child on miss. On hit
  these become zero, state+0x888, hit pointer, table and hash.
* The returned address receives qword 1 and the complete actor buffer
  including inactive and padding bytes. No meaning assigned to those
  bytes. Equal records join at 0x285d01d without these calls or writes.

## Comparison and limits

[Independent Rust](write.rs) agreed in 456/456 comparisons across two
simulated lookup outcomes, 145 writes and 83 skips per pass. Both
guards survived. Four mutations of operand offsets or tag comparison
diverged. No masks. The table, hash and entry helpers are ABI hooks,
so this establishes caller behavior only. Occupied and vacant are
inferred names. No compiled identity, registry or gate claim. Next
resolve which bytes the lookup at 0x3c18260 actually initializes.
