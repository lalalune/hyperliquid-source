# RE-010 #3914: optional-record drop glue 0x3cfe630 of node #115

Issue #3914. Registered under `foundation`: this is compiler-made drop glue for a map type, not `l1-shared` logic.
Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/` instantiates our `L1Map` (from the signature-votes packet's `probe/base`) for several key types and value widths.
Built with the flags in `records.json` (rustc 1.95.0, opt-level 3, ThinLTO, overflow checks), its drop glue for
`Option<Record<(), Address, Address, Time>>` equals the complete FDE `0x3cfe630` (123 B) in all 103 non-relocation bytes.
The other 20 bytes are five four-byte relocation fields. Two builds have identical `.text`.

The same probe also rebuilds 39 generic map functions. `node115-alt-l1map-rows-*` and `node115-upper-twin-57fb600`
registered those on main first, so this packet no longer lists them.

## Acceptance rule

`verify.py` accepts the function only if its size and all bytes outside the probe linker's relocation fields are equal, and:

- every directly called or GOT-reached function has equal size and equal non-relocation bytes in both files;
- imports have the same name;
- allocator and panic slots are the fixed target addresses listed in `PINNED`.

One flipped bit at every 61st unmasked byte must be rejected (2 controls).

## Limits

- The record type is a stand-in. Equal code shows layout and drop order, not the name or fields of the value.
- The callee rule is one level deep: a callee's own callees are not followed.
- `PINNED` names are ours; the target has no symbols to confirm them.

## Reproduce

```
python3 research/work-items/RE-010-node115-l1-map-widths/verify.py
```

Use `--write` to save the live report and body under `work/RE-010-node115-l1-map-widths/`.
Run `python3 -B -m unittest tests.test_l1_shared_map_widths_115` for the controls.

## Checkout-dependent drop references

The original report comparison failed in an offline Rust 1.95.0 build. Across three checkout paths,
only bytes `+0x23,+0x24,+0x54,+0x55` differed from the frozen caller. Both builds in each replay
must have identical `.text` and resolve the two four-byte PLT32 references (addend −4) as follows.

| Operand | Target FDE start | Probe symbol role | Equal bytes outside callee relocations |
| --- | --- | --- | --- |
| `+0x23` | `0x458e100` | `VecDeque::drop` | 226 / 226 |
| `+0x54` | `0x3931db0` | `BTreeMap::drop` | 177 / 177 |

The decoded destinations must equal the function symbols selected by `.rela.text`. All other
115 caller bytes, including both allocator references and the unwind transfer, stay fixed against the
archive. The live drop glue symbol retains the complete recorded type and must have a 16-digit lowercase
hexadecimal Rust suffix and a decimal u64 LLVM suffix. The original report and body keep independent
SHA-256 pins. The verifier compares each body directly to #115 and reproduces the archived comparison
from the archived bytes. No link-specific names or bytes are added to the registry.
