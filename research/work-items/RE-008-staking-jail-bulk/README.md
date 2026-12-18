# RE-008 #3928 · Building the tree of jailed signer sets

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 1960058ee1. Which bulk builder receives CStaking's
jailed_signers epoch rows? This is a dependency result for rust-alloc.
The map caller and the new window share the foundation allocation.

## Reproduce

Run from repository root with fresh work directories on Linux x86-64.
The compiler is rustc 1.95.0 (59807616e), LLVM 22.1.2. The verifier
uses Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Only static
inspection and compilation are used. The probe link is disabled.
No node, visor or probe execution.

~~~sh
p=research/work-items/RE-008-staking-jail-bulk
bash "$p/build.sh" jail27-a
bash "$p/build.sh" jail27-b
python3 -B "$p/verify.py" work/jail27-{a,b} >work/jail27.log
cmp "$p/offline.log" work/jail27.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1d089d0 --stop-address=0x1d090d3 artifacts/node/115/hl-node
~~~

Add --write to the verifier invocation to regenerate. For registration
use `python3 -B "$p/register.py"` and `make catalogue`. The locked
node115-risk-outcome-rmp graph supplies tikv-jemallocator. The Rust
probe instantiates collection, split, iteration and release operations
to share tree helpers. Both builds use ThinLTO, opt-level 3, overflow
checks and v0 symbols. The verifier adapts RE-008-staking-proposal-bulk
and checks object STT_FUNC bodies against full FDE ranges.

## Observations

Addresses are original ELF VAs. The field arm comes from the pinned
RE-008-staking-cstaking-map census. Each row shows the decoded E8 in
its enclosing FDE. census.json includes the raw five-byte calls.

| Caller | Site | Destination |
|---|---|---|
| 0x182ac30 | 0x182baee | 0x1c37fa0 |
| 0x1c37fa0 | 0x1c381db | 0x1aa9830 |
| 0x1aa9830 | 0x1aa9a38 | 0x1b2e650 |
| 0x1b2e650 | 0x1b2e785 | 0x27a89a0 |
| 0x27a89a0 | 0x27a8b1a | 0x2da40b0 |
| 0x2da40b0 | 0x2da4245 | 0x23aa850 |
| 0x23aa850 | 0x23aa912 | 0x1d089d0 |

The map reader loads Round and compares the count to 32,768. Its
value reader 0x19365f0 sets a length of 20 before calling 0x1a03ff0.
The candidate is BTreeMap of u64 rounds to BTreeSet of 20-byte signers.
The name CSigner is inferred from the field and harness. The layout
alone cannot distinguish all address types.

In [0x1d089d0,0x1d090d3) the adjacent round comparison at +0x1f3
jumps over the earlier set's disposal when unequal. The equal case
repeatedly calls 0x2447f90. The node capacity check uses 11 and the
allocation sites request 464, 368 and 464 bytes. At +0x5f6 a count of
5 bypasses stealing. For 4 the deficit passed to 0x1cbfe00 is one.
These are static branch observations. This internal duplicate handling
does not imply that the outer L1Map accepts duplicate input.

## Comparison and limits

Seven codegen units yield 1,614 bytes with an out-of-line iterator step.
Eight units inline the comparison and produce 1,795 bytes. Both fresh
builds agree in each configuration. The unlinked body in bodies.bin
agrees at 1,703 raw positions and all 1,699 unmasked positions.
Among 37 equal-length FDEs only this one and 0x4d058c0 agree outside
the fields. The latter is a disambiguation control outside the lane.
Only the first is registered.

Placement uses seven PLT32, five PC32 and twelve GOTPCREL fields,
each four bytes with addend -4. The verifier recomputes each field
from the recorded destination and checks the complete resulting body.
It checks constant bytes, panic locations, allocation slots and dynamic
memcpy and memmove symbols. Layout addresses are taken from #115.
A wrong call destination survives masking but fails placement. Omitting
any field, shifting a boundary, truncating or changing an allocation
instruction rejects the comparison.

Five direct Rust helpers in helpers.bin also agree after placement.
They include dying_next, two drops, bulk_steal_left and the deduplicating
iterator destructor. The verifier reuses the same symbol bindings on
their internal calls. Helper windows receive no new credit. The primary
FDE 0x10ab618, CIE 0x103d604, personality slot 0x64efa28 and LSDA
0x1c4a64 agree under placement. At 0x1c5b2c0 the object FDE has four
extra trailing DW_CFA_nop bytes. Its LSDA matches. The remaining
helper CFI and any LSDA bytes compare directly.

The original compiler partition, independent linker placement, allocator,
unwinder and external library implementations remain open. No whole-ELF,
runtime, staking denominator or gate claim. Next test whether equivalent
iteration contexts recover the two missing set releases at 0x2fb0a00.
