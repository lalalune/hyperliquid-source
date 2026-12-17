# RE-011 #3918 HyperEVM read dispatcher placement

Component evm, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7b1575460db65981f2b7b7b0c2d31c869e8ca31c, replay on
3a5cd51eca69c8912b191833b7195f875a26bc04. Can all 22 operand
fields in the existing routing.rs dispatcher be placed together?

## Reproduce

From repository root, static only, no dependencies beyond the logged tools.
The script gives the exact rustc flags and binutils invocations. No Cargo graph.

```sh
d=research/work-items/RE-011-i3918-precompile-routing/dispatcher-placement
python3 "$d/check.py" > /tmp/placement.log && diff -u "$d/offline.log" /tmp/placement.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: make doctor completed, make verify and make catalogue-check passed on initial main. Two fresh builds agree on both sections and relocations.
Proof of change: offline.log records every applied field next to its target bytes and every callback slot with its target FDE bounds.
Runtime logs: offline.log is the offline comparison. No captured program executed.

ELF VAs, exclusive ends. readelf -wf confirms 0x38be030..0x38be494.
Use the logged section headers for file coordinates (subtract 0x1000 for text,
0x2000 for data.rel.ro, correcting the parent README). From the prior table
anchor 0x646e4e0 and the unique dynamic memcmp@GLIBC_2.2.5 GLOB_DAT
slot 0x64dfb50, apply S+A-P or GOT-slot+A-P to actual compiler
relocations. No displacement is read from the target body to construct the candidate.
The 21 LEAs converge at 0x38be393, the comparator call at 0x38be3f1
uses r13 loaded at 0x38be3ac, and ff 50 18 at 0x38be477 calls entry+24.

## Implementation and comparison

Existing window node115-fp-i3918-evm-read-precompile-dispatcher-38be030.
One of one bodies relocation-only before placement (1036/1124 raw),
1124/1124 after placement without masks. Shifting the table by 32 or GOT
slot by 8 or flipping the first opcode breaks equality. The entire 672-byte
file table agrees including zero pointer placeholders. Each Rust absolute
pointer relocation names the callback suffix matching its 20-byte key.
Each corresponding target RELATIVE addend selects a distinct FDE start.

## Results and limitations

Attach placement evidence to the existing window only. No new denominator,
gate, whole ELF, runtime memcmp, vtable or callback code identity claim.
The Rust comparison callbacks are stubs. Next connect address selection and
the disabled branch to real read outcomes in the evm crate.
