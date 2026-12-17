# RE-002 #3929 · Teardown registrations from initializer slots

Foundation, RR-04. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `faa693ceea24fe31fc449cb54c1f9d5a3767329f`.
Which callbacks, object addresses and handles are passed to __cxa_atexit
by the [168 initializers](../RE-001-node115-init-array-census/README.md)
and their single-jump wrappers?

## Evidence

Change types: non-ui

Proof of change: The [earlier exact sequence](../RE-001-node115-atexit-registration-family/README.md)
identified 95 initializers passing callback 0x5d36020. [Replay](replay.py)
finds that address in 131 slots and resolves all three arguments at 524
distinct registration instructions from 161 slots. All addresses below and
in [the ledger](sites.tsv) are ELF VAs. No byte masks.

The 168 zero words at 0x63f36c8 have RELATIVE relocations. Slot 1 is the
CRT entry without an FDE. Across 167 complete FDEs, 284 calls or tail jumps
target PLT 0x63f0f80. Another 240 sites occur in the 28 FDEs reached by
wrappers consisting of endbr64 and a direct jump. The stub jumps through
a JUMP_SLOT naming __cxa_atexit. There are 367 calls and 157 tail jumps.
Slots 0, 1, 2, 98, 104, 138 and 167 contribute no sites under these rules.

| RDI source | Instructions | RSI argument |
|---|---:|---|
| Address of one of 118 exact FDE starts | 219 | .bss address |
| Address of one of those callbacks | 75 | Zero |
| Load from GOT 0x64ed5d8 | 230 | .bss address |

The 449 nonzero objects have distinct addresses. All 524 RDX arguments
equal 0x64efa20, a self-referencing RELATIVE slot. This is consistent with
a common DSO handle. The GOT slot has a GLOB_DAT import of the C++11 ABI
basic_string destructor D1. The ledger records the GOT slot for loads and
the function VA for direct callback addresses.

Slot 73 jumps from 0x6006fd0 to 0x60063f0. At 0x6006a1d a RIP-relative
LEA selects 0x6505488. The next LEA into RSI at 0x6006a2e subtracts eight.
The call at 0x6006a74 registers 0x5ffd260 with object 0x6505480.
In contrast, 0x5d84060 clears ESI before the registration at 0x5d8406c.

Test results: [Offline log](offline.log) includes the complete replay
and tests for an altered displacement, wrong digest, ambiguous branch
join, partial register write and invalid reliance on a volatile register.

Runtime logs: [Static analysis only](offline.log). No target execution.

## Reproduce

From the repository root with Python 3.12.3 and Capstone 5.0.7, x86-64
detail mode and Intel syntax. The optional --write regenerates sites.tsv.

```bash
p=research/work-items/RE-002-node115-elf-init-atexit
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_elf_init_atexit_115.py
```

Backward register analysis requires a single value over reachable direct
edges and fallthrough, under SysV register preservation. It omits exception
edges, computed branch targets, and arbitrary transitive callees. Counts
describe static sites. Runtime order, successful registrations, concrete
object types and callback semantics remain open. Next examine the 75
callbacks registered with null arguments for direct global references.
No new text window or component gate.
