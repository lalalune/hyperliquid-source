# RE-007 #3916 Risk deficit scan sized releases

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at revision 8cc81718ad55dcc4c174d871de51fcc4891d3d66. Do the register calls
retain the allocator binding across the loops and landing paths?

## Reproduce

From root, use linked-extension/README.md for the original and current
locked builds of src/node115-risk-deficit-scan/main.rs. Linux x86-64,
rustc 1.95.0, LLD 22.1.2, ThinLTO 13 local CGUs, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The log records replay of the preserved
links with the original physical paths, including both metadata witnesses.
To reproduce the new measurement in the second layout (40-byte prefix):

```bash
p=research/work-items/RE-007-node115-risk-deficit-scan
bash "$p/linked-fold/build.sh" work/mr25a work/mr25b
python3 -B "$p/sized-drop/drop.py" work/mr25{a,b}/release/recon | cmp - "$p/sized-drop/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest -v -k committed -k records -k corrupted -k threshold -k target tests/test_risk_deficit_{rows,scan}_115.py
```

## Evidence

Before, six RIP-relative loads were bound but the register calls had
no path proof. Now all 12 register calls in these six full FDE intervals
resolve through RELATIVE slot 0x64df4a0 to 0x635de30. The two identical
second-layout links use slot 0xd6dc8 to _rjem_sdallocx at 0x8d210.
ELF VAs below. Argument and reaching-definition comparisons use relative
instruction offsets, no code masks. Raw bodies and roots in result.json.

| Function start | Register | Calls in address order |
|---|---|---|
| 0x3d9bdf0 | r13 | 0x3d9c06a, 0x3d9c0c1, 0x3d9c0e6 |
| 0x3ebf2d0 | r15 | 0x3ebf4da, 0x3ebf530, 0x3ebf556 |
| 0x45921c0 | r12 | 0x45921fa, 0x459227f, 0x45922aa |
| 0x3d85e60 | r13 | 0x3d85eb1 |
| 0x36d2c20 | r13 | 0x36d2c71 |
| 0x38eeba0 | r13 | 0x38eebf1 |

The first call of each triple uses r14 and 40 bytes, consistent with
a list node. Each remaining call tests a capacity word, loads the next
word as pointer and passes 48 times capacity (shift by four then triple,
modulo 2^64). All clear edx. Rust roles inferred from linked symbols.
The walk starts unbound at entry and every nonzero local landing pad,
takes both conditional successors, kills on register writes and assumes
returning calls preserve SysV callee-saved registers. Each load displacement
and call register low-bit mutation fails independently, 18 per image.

## Limits

Seven focused tests passed. Both previous layout reports compare exactly.
The original and second ELF digests remain distinct, with different vendor
prefixes and dependency fingerprints. Caller placement remains 858/862.
No tail-jump or allocator body equality follows from this check. The default
linked sized free spans 152 bytes by symbol size and lacks the target's
page test at 0x635de49. Next compare this scan with stats and profiling
enabled. No captured execution, new registration or gate.
