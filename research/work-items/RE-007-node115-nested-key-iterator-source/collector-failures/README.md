# RE-007 #3916 allocation errors and landing pad effects

Risk, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 31789b3c3de9c753797ee597c3144503a456f5bf established successful
growth and the two cleanup edges. This tests the error argument order
and cleanup effects separately.

## Reproduce

From project root on Linux x86-64 with Python 3.12.3 and rustc 1.95.0

```bash
set -eo pipefail
d=research/work-items/RE-007-node115-nested-key-iterator-source/collector-failures
bash "$d/replay.sh" | diff - "$d/results.txt"
```

This first reruns ../collector-growth including its Rust comparison.
The additional observations use only static interpretation. The synthetic
35-hit case uses wrapped rings and a moving allocator. No actual OOM,
unwinder or captured process runs.

## Evidence

Change types: non-ui
Test results: Ten injected null returns, eighteen simulated transfers
from protected call sites, two forced empty capacities, six detected
instruction changes. Both collector FDEs were covered.
Proof of change: In each of 0x5b90730 and 0x5b918f0 the initial 128-byte
failure enters +316. Later failures at 256 through 2048 bytes enter
0x5963a8e after the grow helper. Both pass (8,size) to 0x141e264.
The nonzero alignment branch reaches 0x141e251 which exchanges the
arguments. 0x5c827a0 exchanges them again. 0x5c9af00 stores alignment
then size in adjacent stack words and passes their address to 0x5c78370.
Runtime logs: results.txt records ELF VAs, RELATIVE bindings, FDE ends,
up to 32 bytes per helper, both cold tails, successful allocation history,
error tuples, frees and resume tokens. See ../collector-growth for complete
collector and reserve bytes and ../collector-unwind for LSDA derivation.

## Conditional cleanup

Before a selected call at +197 or +237 the interpreter supplies a token
in RAX and transfers to +332 with the live collector stack. At both pads
the observed free arguments are the current pointer, capacity times 32
and zero flags. The resume call gets the original token even after
poisoning RAX. Forcing capacity zero skips the free. Changing the initial
alignment reaches the final stack pair, changing shift 5 to 4 halves
the free size, and reversing the zero test suppresses a required free.

The transfer is synthetic and independent of null returns. No inference
that allocation failure unwinds. Stop at the allocation sink, sized free
and resume interfaces. No new byte comparison, masks, registry or gate
claim. Next test native filtered cursor layout against a Rust 88-byte
value projection and the optional supplemental state.
