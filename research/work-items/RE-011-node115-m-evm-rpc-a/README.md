# RE-011 #3922 · Cleanup during EVM RPC router construction

Can independent Rust recover the two private cleanup functions reached
from router initialization, including failure of a destructor?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checked on main 38e8d57f39b82ebf12b82f223dddc714f4fbc3de. MIT.

## Evidence

Change types: non-ui

Proof of change: The [#3922 inventory](../RE-011-i3922-evm-rpc-function-inventory/inventory.tsv)
lists both as C private callees. The catalogue had no evm-rpc extent
mismatch and neither address had a registered body. [Batch 2](../RE-011-node115-evm-rpc-identity-batch-2/)
recovered the constructor and selector. This adds two independent
complete compiler bodies and exception tables. The outstanding code
gap is valid locally. The checkout does not establish issue authorship.

Runtime logs: [Static comparison and controls](offline.log),
[raw differences and targets](records.json), [unchanged object code](bodies.bin)
and [two proposed rows](candidates.json). No registry or gate change.

Test results: Both comparisons and 20 negative controls passed. Run from
repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. GNU objdump 2.42 was used for inspection.

```sh
set -eu
p=research/work-items/RE-011-node115-m-evm-rpc-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/m-evm-rpc-a.log
cmp "$p/offline.log" work/m-evm-rpc-a.log
```

The script runs the following compiler commands with a temporary directory
under work as t. Initial capture used python3 -B "$p/replay.py" --record.

```sh
t=$(mktemp -d work/rpc.XXXXXX)
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type=lib "$p/handles.rs" -o "$t/libhandles.rlib"
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type=lib --extern handles="$t/libhandles.rlib" "$p/cleanup.rs" --emit=obj -o "$t/probe.o"
```

Initial make doctor reported Ghidra unavailable. make verify passed
artifact signatures and imports then stopped on the existing
tools/elf_index.py packet digest mismatch. Full checks remain centralized.

## Observations

The router calls through 0x64e22a8 at 0x2e37647 to 0x175ceb0. Its
0x175d1a1 call reaches 0x16eeaa0. Two unwind paths there pass stack
addresses +0x5f0 and +0xa0 to 0x16e7320. It conditionally releases a
buffer, invokes the first table entry through the nullable object at
+0x50, then decrements counts through +0x68 and +0x78. The slow paths
share GOT slot 0x64e21f8 resolving to 0x5ce88c0. On failure of the
callback both counts still receive cleanup. Failure of the first slow
path leaves only the second to release.

At 0x2e3858d the router passes stack +0x460 to 0x2ddeb60. It calls
0x15516f0 through 0x64e1088 on +0x10 and tail jumps to 0x2dd79c0 on
+0x38. If the first call unwinds, the landing pad calls the same
second helper and resumes unwind. Both bodies have a double-panic edge.

| Complete FDE | Raw equal | Equal outside relocations | Exact LSDA bytes |
| --- | ---: | ---: | ---: |
| 0x16e7320..0x16e73c4 | 136/164 | 136/136 | 36 |
| 0x2ddeb60..0x2ddeba1 | 45/65 | 45/45 | 28 |

The replay checks indexed extents against PC-relative FDE and LSDA
fields, then compares whole symbols. Only four-byte GOTPCREL and PLT32
operands with addend -4 are excluded. Every offset must coincide with a
decoded call or jump and every destination and relevant GOT addend is
checked separately. Each row rejects an opcode flip, truncation, removal
of a relocation, a changed LSDA call-site byte and one redirect per edge.

## Inference and limits

The Rust models use field drop order, Arc ownership and an opaque
callback. The semaphore and lock roles follow the registered slow path
and lock registry helper. The compiler emits the landing pads. The
nested function models a local call boundary only. Opaque fields
establish offsets, without establishing concrete types, whole router
size, allocator internals, callback table contents or helper identity.
Neither body is raw equal. No linking, captured execution, full
initialization rebuild or whole-node equivalence is claimed.
