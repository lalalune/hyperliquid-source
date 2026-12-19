# RE-010 #3919: independent check of the #115 validator-entry twins 0x560fa10 and 0x55fbb50

- Component ID: `exchange` (validator action, `l1/src/exchange/impl_user.rs:195:40`). Windows checked:
  `node115-fp-action-dispatch-timed-cvalidator-560fa10` (0x560fa10, 1,381 B) and `node115-xcopy-55fbb50`
  (0x55fbb50, 285 B), registered as copies of the matched `node115-exchange-validator-action-2c77640` and
  `node115-i3919-exchange-ok-or-forward-2c6bad0`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `e1b0dec0a2b84b1c5adb7b35398918397331b8d6` (main when the table was derived)
- Claim status: observation. Target bytes are decoded with capstone; nothing is executed. The registry's
  comparison results are not used; only the relocation lists it cites are read, to check them against the
  derived fields.
- Scope included: the four FDEs, every pc-relative field that leaves them, and the function pairs those fields
  reach, recursively. Excluded: the rebuild of `probe.rs` (the registered compiled bodies are used as given) and
  the code behind GOT slots that both sides read at the same address.

The issue's quick item "Register 0x560fa10 together with its callee 0x55fbb50" is already done on main by the two
windows above. This packet checks them independently of the tools that registered them.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-validator-entry-twin-check/verify.py
(cd research/work-items/RE-010-node115-validator-entry-twin-check && sha256sum -c MANIFEST.sha256)
```

Ubuntu 24.04, Python 3.12.3, capstone 5.0.7, `tools/x86_115.py` for the ELF, RELATIVE and FDE views (about 2 s).
`verify.py --write` regenerates `pairs.tsv`; without it the derived table must match byte for byte. `offline.log`
is the output of the first command.

## Evidence

For each pair (original, twin) `verify.py` requires:

1. exact FDE extents: `0x2c77640..0x2c77ba5` and `0x560fa10..0x560ff75` (1,381 B), `0x2c6bad0..0x2c6bbed` and
   `0x55fbb50..0x55fbc6d` (285 B);
2. outgoing fields from a full linear decode with no gap: `call`/`jmp`/`jcc` rel32 leaving the function and every
   rip-relative operand. Both sides must have the same field offsets and widths and equal bytes everywhere else;
3. the registered source bodies (`RE-010-node115-callers-and-handler-twins-wave3/rebuilt.hex` at 4850 and
   `RE-008-node115-staking-identity-batch-8/bodies.bin` for the entry, `RE-010-i3919-exchange-ok-or-forward/rebuilt.hex`
   for both wrappers) equal to the target outside those fields;
4. each pair of field destinations is the same address or equivalent. Two functions are equivalent when their
   FDEs have the same size and steps 2 and 4 hold for them. A GOT slot is followed through its RELATIVE addend; a
   GLOB_DAT import must be the same slot. A Location compares by path, line and column. A jump table (`cmp idx, n`;
   `ja`; `lea`; `movsxd`; `add`; `jmp`) must send its n + 1 entries to the same offsets in both functions;
5. the cited relocation lists (wave3 record 4, batch-8 record 0, exact-copy `strict.json` record 706,
   `bindings.json` record 0) at exactly the derived offsets and widths. Every bound target and referent pair must
   equal the derived destination.

Result (`pairs.tsv`, 51 fields):

| Pair | Fields | Same address | Equivalent |
| --- | --- | --- | --- |
| entry `0x2c77640`/`0x560fa10` | 10 | 5: slots `0x64e4f48`, `0x64e7f00`, `0x64e7f08`, `0x64e7f10`, `memcmp` `0x64dfb50` | Location `0x644d9d8`/`0x64aa680` (both `impl_user.rs:195:40`); drop `0x2c94f00`/`0x5630000` (twice); clone `0x2cd8480`/`0x5659f70`; wrapper `0x2c6bad0`/`0x55fbb50` |
| wrapper `0x2c6bad0`/`0x55fbb50` | 2 | delegation slot `0x64e7e70` | drop `0x2c94f00`/`0x5630000` |
| drop `0x2c94f00`/`0x5630000` (842 B) | 16 | 7 (slot `0x64df4a0` six times, PLT `0x63f0a50`) | jump tables `0x60b06c`/`0x927efc` (156 entries), `0x60b2dc`/`0x92816c` (26), `0x60b3d4`/`0x928264` (7), `0x60b344`/`0x9281d4` (36); `0x2c96c90`/`0x5631740` (209 B; two jumps and a call), `0x2ca2460`/`0x563cec0` (226 B; two jumps) |
| clone `0x2cd8480`/`0x5659f70` (671 B) | 14 | all: slots `0x64df480`, `0x64df508`, `0x64df498`, `0x64df4a0`, PLT `0x63f0a50` | none |
| `0x2c96c90`/`0x5631740`, `0x2ca2460`/`0x563cec0` | 5, 4 | all | none |

Raw-equal bytes against the registered source: `0x560fa10` 1,351/1,381, `0x2c77640` 1,344/1,381, `0x55fbb50`
279/285 and `0x2c6bad0` 278/285. Outside the fields, every byte is equal (40 B of fields in the entry, 8 B in the
wrapper). All four cited relocation lists agree with the derived fields. Wave3 and batch-8 each bind 10 targets, and
`strict.json` gives 2 referent pairs; every one equals the derived destination.

Corruption controls (each makes `verify.py` fail; `offline.log` gives the reason):

- one twin byte outside the fields: the bodies differ at +64;
- the twin's wrapper call retargeted to the drop copy: FDE sizes 285 and 842 differ;
- the wrapper twin reading the registration slot `0x64e7f10`: `0x3c34fd0` (2,622 B) and `0x3c3d480` (8,082 B)
  differ;
- the clone twin reading the `memcpy` slot for `alloc`: no equivalence between two imports;
- one drop-twin jump-table entry moved by one byte: the tables reach different offsets;
- the twin Location's line set to 196: the Locations differ.

## Implementation and comparison

No Rust change and no registry change: both windows stand as registered. The check is independent of the tools that
registered them, `RE-001-node115-exact-copy-registration` (the wrapper) and the wave3 twin packet (the entry).
It decodes with capstone instead of the shared decoder and compares the callee functions recursively, jump tables
included, instead of comparing strings and source locations only.

## Results and limitations

- Metrics: 2/2 windows confirmed (1,666 B); 51/51 fields checked (36 same address, 15 equivalent); 5 function pairs
  compared recursively; 4/4 cited relocation lists agree; 6/6 corruption controls detected. No gate is requested.
- Same-address GOT targets are not compared further, since both sides reach the same code. The PLT stub
  `0x63f0a50` is treated as a fixed address.
- The jump-table rule only covers that one instruction shape. A different rip-relative data use without a
  Location or a RELATIVE slot fails the check rather than passing it.
- Next question: does the same recursive check hold for the 66 exchange `node115-dcopy-*` windows (27,000 B)? These
  are registered from `RE-001-node115-exact-copy-registration/differing.json` as copies whose callees or data
  differ, with "Concrete type not established". Which of their differing referents are equivalent copies, and
  which are code that really differs?
