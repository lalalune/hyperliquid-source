# How is the selected component name packaged for formatting?

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The byte index selects a pointer and a length from separate
tables. The probe reconstructs all thirteen names from base
through evm_rpc. Each slice is checked against the image,
including the distinct infra and trade entries at 2 and 5.

The slice occupies rsp+8 and rsp+16. The next pair holds
its address and a formatting function. Only after constructing
this argument does the function load both sink words. The
call uses a two-byte format descriptor and the argument
address at rsp+24. The probe assumes a valid index below
thirteen and does not infer a specific caller or log level.

Run python3 research/work-items/RE-001-i3929-component-label-format/verify.py
from the root with Rust 1.95.0 for Linux x86-64. ThinLTO uses 16 units,
inline threshold 450 and loop rotation header limit two.
[Records](records.json) show 75/94 raw, 74/74 fixed, 5 placements
and 94 mutations. No captured code runs.
