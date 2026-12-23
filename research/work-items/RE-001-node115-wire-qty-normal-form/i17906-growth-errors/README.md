# RE-001 #17906 · Which failure does WireQty writer growth report?

Linux x86-64 #115 assets / rust-alloc / rust-core. Target SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b6c816781e510b65ce4e84a55bc4cd034bd2a0d9. Offline static ELF analysis.

## Reproduce

Use the same two locked RE-004 release builds and commands as
../i17906-unwind-routing/README.md with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. From the root run

```bash
q=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-growth-errors
(cd "$q/../i17906-writer-growth" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/errors.py" >work/i17906/errors.txt && diff -u "$q/raw.txt" work/i17906/errors.txt
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Previously both reserve exits ended at slot 0x64df498. Replay follows
the two writer calls again and decodes five additional complete FDEs.
All coordinates are ELF VAs. Names are inferred from linked Rust symbols.

| Entry | Inferred role | Raw equal / bytes |
|---|---|---|
| 0x141e264 | handle_error | 13/21 |
| 0x141e280 | capacity overflow | 19/29 |
| 0x1680e80 | panic_fmt | 41/44 |
| 0x141e251 | handle_alloc_error | 15/19 |
| 0x5c827a0 | allocation error shim | 16/19 |

At 0x141e268 the handler tests RDI. Zero (including the reserve
addition carry path) selects 0x141e26d. The destination supplies
RDI = 0x456d73, ESI = 35 and RDX = 0x63f3cf0 to panic_fmt.
Interpreting the odd immediate as a tagged static length (35 >> 1)
gives 17 matching bytes, capacity overflow. This interpretation is
supported by the distinct following bytes in raw.txt. The target
continues directly into another string. The full 24-byte location
record matches before relocation. R_X86_64_RELATIVE points to 80
matching path bytes at 0x44a7ae identifying rustc 59807616e,
library/alloc/src/raw_vec/mod.rs line 28 column 5.

Nonzero RDI branches to 0x141e273. The next two bodies each exchange
RDI and RSI through RAX, restoring the incoming pair at the call
through 0x64ec700. This distinguishes layout-bearing allocation failure
from capacity overflow even though both use the same reserve error slot.

## Comparison and limits

Both linked builds yield 104/132 equal raw and 100/100 outside eight
four-byte RIP displacements (six indirect calls and two LEAs). raw.txt
lists each mask, mismatch index, complete body, FDE address, resolved
slot and digest. The comparison rejects a reversed branch, extended
message, changed line and changed path. The two final sinks are resolved
only by address. No claim about actual allocation failure, panic runtime,
hosted CI or whole-node identity. Context for existing dependency windows
only, no registration or gate requested. Next compare the four growth
allocator destinations and distinguish shims from allocator bodies.
