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

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift.
