# RE-010 #3920 DEX creation counts and mode

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at source base 0de8578ce53554c70f403c457b99a6d047e920e8.

## Reproduce

From repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/creation-exchange/replay.sh`.
Only synthetic offline Rust runs. See [offline.log](offline.log) for tool versions,
hashes, ELF VA ranges, FDEs, relocation and raw checks.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log)

Proof of change: The previous creation gate required three independent values.
CreationInputs::from_exchange now joins the 0x2c46270 caller and 0x4469de0
constructor (call slot 0x64e7c28). RSI points at stack +0x200 whose
first pointer is exchange +0x3ac0. The qword at +16 is checked against
1999. RDX points at stack +0x30. Its +0x58 pointer is exchange +0x90
saved through stack +0x50 in the callee, then R8. The unsigned bound
at 0x4469fdb reads +0x28 from there. R13B from exchange +0xb9a goes
to stack +0xb0, hence argument +0x80 then R14B. On successful owner
scan the low flag bit selects the comparison with 3 before collateral
zero is checked. See [earlier admission](../creation-collateral/README.md).

## Implementation and comparison

Test results: Base harness fails E0599. In src/dex-registry both locked
profiles pass 27 tests plus two doctests. The pair test clears the buffer
before registration and checks existing rows bypass the constructor.
Short views return None as a Rust safety boundary. Capstone extracts field
offsets, immediates and tags from .text (VA minus 0x1000). Manually traced
branch order assumes successful owner scan, valid name and supported index.
Zero denotes continuation. Each build matches 1024/1024 cases including
unsigned high bits and count equality. Flipping kind bit zero diverges
48 times and flipping bit 56 of asset count diverges 96 times.

## Results and limitations

No compiled match, normalization, registration or full gate claimed.
Next recover supported indices from the two spans passed to 0x3d71740.
