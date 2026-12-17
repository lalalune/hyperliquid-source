# RE-010 #3920 · Which removal and once cell does HIP-3 resume use?

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. The [earlier comparison](../../RE-001-i3920-hip3-check-and-subdeployers/)
masked 15 four-byte fields per caller and described one common helper.
The [halt trace](../) identified removal for the first caller.

## Evidence

Run from the project root with Python 3.12.3, Capstone 5.0.7 and GNU
binutils 2.42. Only static reads of the ELF and existing Rust comparisons.

```sh
p=research/work-items/RE-010-node115-exchange-halt/resume-links
python3 "$p/verify.py" > work/resume.log && diff -u "$p/offline.log" work/resume.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Raw log](offline.log) gives linked ELF VAs and exclusive ends from
readelf -wf, decoded operand bytes, SHA-256 and RELATIVE addends.
The call at 0x2c4aa56 selects the first row. All three 308-byte
FDEs test the +0x378 niche then the +0x468 disabled byte on HIP-3.
Nonzero returns 0x178 without touching +0x4c8. Otherwise the global
asset on stack and +0x4c8 address go to these distinct callees.

| Caller | Call | BTreeMap removal | Tracking helper |
|---|---|---|---|
| 0x2bee530 | 0x2bee5b1 | 0x243fb20 | 0x1d5e4a0 |
| 0x54c9810 | 0x54c9891 | 0x51d6a30 | 0x4d2fe70 |
| 0x54c9950 | 0x54c99d1 | 0x51d6a30 | 0x4d2fe70 |

Both removals decrement length at +16 on hit and return AL=1.
A miss returns zero. Both paths select 0x1a2 on normal return.
Only a hit reads 0x64f01d8 and only nonzero takes the slow path.
The [build-mode investigation](../../RE-005-node115-lu-lazylock-consumers/)
identifies this cell. Its initializer relocation is at 0x64f01c0.
The object addends +4 and -4 in the previous LazyLock<u64> model
imply an 8-byte separation. Actual separation is 24, contradicting
that layout at **six** masked sites across the three bodies.

The error vtable at 0x648c5f8 points back to the same 0x44e0810
as normal and cleanup drops, with size 112, alignment 16 and method
0x46ef6d0. The slow path uses a separate 8/8 closure table and
0x64df9f0. The log resolves the unwrap, cleanup and Once GOT entries
and checks the unwind PLT.

## Results and limits

45/45 PC-relative destinations verified against the explicit plan.
45/45 displacement mutations rejected independently of ELF digest.
Six existing source-built dependency bodies rechecked byte for byte
without masks, including both removals but only the first tracking helper.
These are observed bindings, with no new compiled windows or gate request.
The second tracking helper, drop semantics, closure behavior and other
callers remain open. Next compare a Rust set and 24-byte lazy payload
against all three callers with the actual relocation addends.
