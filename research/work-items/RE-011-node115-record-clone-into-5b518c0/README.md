# Node #115 record `clone_into` at 0x5b518c0

Static reconstruction of one complete x86-64 function. The captured ELF is never executed.

| Property | Observation |
|---|---|
| Node #115 SHA-256 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Range | `[0x5b518c0, 0x5b51ab3)`, file offset `0x5b508c0`, 499 B |
| Unwind | FDE 119661 at `0xfd3224`, CIE `0xca6ed8`, 36 equal CFA ops excluding padding, no LSDA |
| Comparison | 495/499 raw, 495/495 outside the relocation, 100.00%, `diffs=[]` |
| Relocation | one R_X86_64_PLT32 at +0x1d3, addend -4, target `0x5963a10` |
| Direct E8 caller | `0x4ed3001` |
| Target body SHA-256 | `a11ebf44af2667f8bb5ac3c5aa27cfb8b0a57fb10b4203e86bfddd2a1e7eaa26` |

## Behaviour

`<[Record]>::clone_into(&mut Vec<Record>)` for a 96-byte, 8-aligned element.
It truncates the destination to the source length, updates the surviving
elements in place, reserves (`additional`, align 8, size 0x60) if capacity is
short, then appends clones of the remaining source elements.

| Offset | Access | Reconstructed as |
|---|---|---|
| 0x00 | three 16-byte copies | three `Option<u64>` |
| 0x30 | 8-byte scalar | `u64` |
| 0x38 | 12-byte copy | `[u32; 3]` |
| 0x44 | 2-byte scalar | `Option<u8>` |
| 0x46 | 1-byte scalar | `bool` |
| 0x48 | 20-byte copy | `[u8; 20]` |

## Replay

Needs Rust 1.95.0 in PATH. Set `HL_NODE_115_BIN` to the ELF for live mode.

```sh
sha256sum -c MANIFEST.sha256
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$(mktemp -d)" PYTHONDONTWRITEBYTECODE=1
(cd harness && cargo test --release --offline --locked)
python3 -B verify.py --live
python3 -B verify.py --offline
python3 -B ../../../tests/test_record_clone_into_5b518c0_115.py
```

Both modes rebuild the harness and require every mutation control to fail.
Live mode checks the ELF digest, FDE, CIE, CFA, callee FDE start and callers.
Offline mode uses the target body saved in `evidence.json` instead.
The verifier is self-contained and does not import the repository tools.

## Limits

Names and field types are inferred. Several types compile to the same bytes:
`(u8, u8)` or `(bool, u8)` at 0x44, or six `u64` in a tuple at 0x00, for example.
The explicit field-wise `clone_from` is also an inference: the derived version
tried here did not match. `reserve_samples` exists only to keep the
shared reserve helper generic. The helper body is not claimed as matched, and
this is not evidence of whole-node equivalence.
