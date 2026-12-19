# RE-011: independent re-derivation of seven relocation-qualified bridge-path windows from node #115 bytes

- Component ID: bridge (#3917), identity gate. The gate needs an
  independent review of each compared window. This packet re-derives the
  comparison of the registered windows whose packets record both
  destinations of every relocation field: `RE-010-i3917-bridge-outstanding-counts`,
  `-finalized-count`, `-event-ring`, `-voter-vectors` and `-event-vacancy`.
  That is six `bridge` windows (5,773 B) and one `foundation` (rust-alloc)
  window from `-event-ring` (1,028 B). As of origin/main `0d3bec25ac`, no
  other bridge window records both destinations.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: the repository base is in
  `offline.log`. The probe bodies are the committed `bodies.bin` excerpts
  of the five packets. Nothing was rebuilt.
- Claim status: observations. `verify.py` reads the ELF and the committed
  probe bytes. It does not use the packets' comparison fields, their
  `raw_difference_offsets`, or the relocation addends. It uses
  `tools/x86_115.py` only to load the image, list FDE starts, read
  `.rela.dyn` and decode Locations, and it uses capstone to decode.
- Scope included and excluded: the seven windows below. Excluded: whether
  each probe destination is the same function as its target destination.
  That needs the probe ELF, and only the target side is checked against
  #115 here (the destination is a registered window). Also excluded are
  the other 432 bridge windows: 256 use other record schemas (for
  example relocation offsets without destinations), and 176 have no
  relocation list.

## Reproduce

From the repository root, with Python 3 and capstone. The node binary is
read as bytes and never executed.

~~~sh
python3 research/work-items/RE-011-i3917-bridge-window-revalidation/verify.py
(cd research/work-items/RE-011-i3917-bridge-window-revalidation && sha256sum -c MANIFEST.sha256)
~~~

`--write` regenerates `records.json`.

## Evidence

For each window, `verify.py` checks the following:
1. `[start, end)` is an exact `.eh_frame` FDE, and the target and probe
   bodies hash to the registry's `target_body_sha256` and
   `source.body_sha256`.
2. Every byte that differs lies inside a declared 4-byte relocation field.
3. Capstone decodes both bodies linearly to the FDE end. Each field's
   destination is computed from the instruction that holds it: the branch
   target, or the next instruction plus the RIP displacement. On the
   target it must equal the record's `target_va`. On the probe, at the
   record's probe start, it must equal `probe_va`.
4. A `.text` destination must be an FDE start, and a `.plt` destination is
   accepted. A GOT slot must have the `.rela.dyn` entry the record names:
   the RELATIVE addend (`target_got`, `node_got_value` or `function`) or the
   GLOB_DAT symbol. A Location reference must decode to the recorded
   `file:line:col`, with the `/rustc/<commit>/` prefix removed.
5. Each code destination, called directly or loaded from a RELATIVE GOT
   slot, is looked up among the registered windows.

| Window | Component | Bytes | Fields | Differing bytes | Equal outside fields | Destinations | Callees registered |
|---|---|---:|---:|---:|---:|---|---:|
| `0x370d730` event-vacancy | bridge | 523 | 11 | 41 | 479 | 3 FDE, 5 GOT RELATIVE, 1 `.rodata`, 1 Location, 1 PLT | 8/8 |
| `0x3daacf0` voter-vectors | bridge | 840 | 8 | 30 | 808 | 3 FDE, 4 GOT RELATIVE, 1 PLT | 7/7 |
| `0x3daf460` event-ring | foundation | 1,028 | 15 | 58 | 968 | 5 FDE, 6 GOT RELATIVE, 3 GLOB_DAT, 1 PLT | 11/11 |
| `0x3dd9f10` voter-vectors | bridge | 784 | 8 | 29 | 752 | 3 FDE, 4 GOT RELATIVE, 1 PLT | 7/7 |
| `0x4351f60` finalized-count | bridge | 1,134 | 11 | 38 | 1,090 | 7 FDE, 2 Location, 2 GOT RELATIVE | 9/9 |
| `0x43523d0` outstanding-counts | bridge | 1,150 | 11 | 39 | 1,106 | 7 FDE, 2 Location, 2 GOT RELATIVE | 9/9 |
| `0x4352bd0` outstanding-counts | bridge | 1,342 | 15 | 53 | 1,282 | 11 FDE, 2 Location, 2 GOT RELATIVE | 13/13 |

Corruption controls (`records.json`, `controls`). For each window, a
flipped probe byte outside every field must fail check 2, with its digest
updated so that check 1 passes. A first `target_va` moved by 0x10 must fail
check 3. All 14 controls are rejected.

A first version of the check took destinations from the record addends.
It flagged `0x3daf460+0x3df` wrongly: that field's probe relocation is
against a section symbol (addend 139868), while the instruction is `call
0x3d8be20`, as the record says. Decoding the instruction settles it, and
the check no longer reads addends.

## Results and limitations

- 7/7 windows confirmed, 6,801 B (bridge 6 windows, 5,773 B). 79
  relocation fields, 288 differing bytes, all inside fields. 6,485 bytes
  outside fields, all equal.
- 64/64 code-destination references (direct, or through a RELATIVE GOT
  slot) land on registered windows.
- 14/14 corruption controls rejected.

No divergence was found, so no window or registry entry changes. This
confirms the target side of each relocation. It does not show that the
probe's callee at `probe_va` is the same function as the target's (the
probe ELF is not committed), and it does not cover the other 432 bridge
windows. No progress gate is requested. Next question: re-derive the 256
bridge windows whose records give relocation offsets without destinations
(for example `RE-001-node115-exact-copy-registration/differing.json`), by
decoding both bodies the same way. Where the probe body is an unlinked
object, its relocation entries name the callee instead.
