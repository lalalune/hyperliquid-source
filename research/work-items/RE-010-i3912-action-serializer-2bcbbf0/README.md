# RE-010 · #3912 · 11th Action serializer dispatcher (`0x2bcbbf0`)

- **Target binary:** `artifacts/node/115/hl-node`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `action-wire` (Issue #3912)
- **Rule H:** Independent fresh `rustc 1.95.0` (LLVM 22.1.2) ThinLTO build (`serializer_2bcbbf0`) specifically compiled for `0x2bcbbf0..0x2bce565` (zero body reuse across differing callees).

## Result

| FDE | Jump Table | Size | Raw Equal | Equal Outside RELA | Placed |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x2bcbbf0..0x2bce565` | `0x6095dc` (92/92 arms) | 10,613 B | 8,786 / 10,613 | 8,765 / 8,765 | 10,613 / 10,613 |

- Completes **11/11** compiled `Action` 92-variant serializer dispatchers in node `#115`.
- Two independent clean builds produce byte-identical objects (`object_sha256` verified).
- Replay executes 460 typed Rust handoffs covering all 92 variants + 134 VoteGlobal niche tags + `SpotUser` by-value `u32` boundaries.
- All 372 PC32 (jump table + 4 strings per arm) and 90 PLT32 call relocations are bound and verified against `#115` `.rodata` strings and `.eh_frame` child FDE starts; all 462 shifted-binding controls, byte-mutation controls, 368 jump-table mutation controls, and truncation controls are rejected.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-010-i3912-action-serializer-2bcbbf0/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_action_wire_i3912_serializer_2bcbbf0_115 -v
(cd research/work-items/RE-010-i3912-action-serializer-2bcbbf0 && sha256sum -c MANIFEST.sha256)
```
