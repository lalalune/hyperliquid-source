# RE-007 #3916 · Deficit collection through RawVec growth

Risk, rust-alloc dependency. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5c247384491ac62d69a9e17f67aea2e3db44ff67. Static analysis only.

## Reproduce

Use the unchanged src/node115-risk-deficit-consume lock and the two
[linked builds](../linked-consumers/README.md) with rustc 1.95.0
(59807616e), LLVM 22.1.2, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Run from the repository root. No ELF execution.

```bash
d=research/work-items/RE-007-node115-risk-deficit-consume
bash "$d/linked-consumers/link.sh" work/risk-consume1 work/risk-consume2
python3 -B "$d/deficit-growth/growth.py" work/risk-consume{1,2}/release/recon | cmp - "$d/deficit-growth/result.json"
CARGO_NET_OFFLINE=true python3 -B -m unittest tests/test_risk_deficit_{consume,collect}_115.py -k committed -k records -k corrupted -k manifest
```

## Evidence

The previous comparison stopped at the reserve entry. The exact same two
linked files now connect the call at ELF VA 0x35c32b2 to reserve and its
growth and error paths. result.json retains both caller sequences, complete
FDE-bounded bodies, symbols, operands and relocation records. At the call
ecx=8 and r8d=48. For this layout the unsigned length addition carries to
the zero-argument error discriminator. Otherwise reserve takes the maximum
of required length, doubled capacity and four. Growth checks multiplication
overflow and a byte limit of 2^63 minus alignment. With positive valid
48-byte rows, alignment 8 selects malloc on empty capacity or realloc on
nonempty capacity. Both extended-alignment branches are present. A null
allocation carries alignment and byte size to the error dispatch. Only
success commits the pointer and capacity. Rust names are source attribution.

## Implementation and comparison

| Target VA | Raw code | Placed | FDE VA | Raw FDE |
|---|---:|---:|---|---:|
| 0x43bd910 | 130/142 | 142 | 0xea5250 | 38/44 |
| 0x43bd550 | 217/233 | 233 | 0xea513c | 49/56 |
| 0x141e264 | 13/21 | 21 | 0xca7208 | 23/28 |

Nine signed call displacements bind direct addresses or GOT slots. Each
FDE rebinds CIE distance and PC. Seven unique R_X86_64_RELATIVE entries
match 115/168 raw and 168/168 after placing slot and addend low words,
retaining both upper halves and type unchanged. No masks. All 692 byte
flips and 29 binding shifts rejected across distinct records. Eight focused
tests passed (tests.log).

## Results and limitations

Three dependency windows already credited from other builds. No new code
or gate requested. Controller candidates pending deduplication are the
three FDEs and seven 24-byte records at target_va in result.json. Allocator
entry bindings stop before jemalloc bodies. No producer or node identity.
Next follow both failure arms and check the diagnostic data.
