# RE-001 #3926 . <&L1Map as Debug>::fmt through DebugMap::entries, 0x2d49a20, 0x4d99510 and 0x4d9aa20 (3 x 337 B)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only; the captured binary is never run and the probe is compiled, never run. No gate change.

## Result

Three complete .text FDEs, one distinct compiled body, equal a rustc 1.95.0 ThinLTO object outside relocation fields
(offline.log): 1,011 bytes, 942 raw-equal, 6 four-byte fields per copy. All three are newly registered in
research/byte-windows/fp-foundation.json as `node115-l1map-ref-debug-entries-<start>`; `overlaps.py` printed no overlap.

| #115 FDE | Bytes | DebugMap::entries callee | Incoming reference |
| --- | ---: | --- | --- |
| 0x2d49a20..0x2d49b71 | 337 | 0x25f7da0 (474 B) | RELATIVE slot 0x643ba98 |
| 0x4d99510..0x4d99661 | 337 | 0x50ed620 (474 B) | RELATIVE slot 0x64b6a98 |
| 0x4d9aa20..0x4d9ab71 | 337 | 0x50ed800 (474 B) | RELATIVE slot 0x64bcc78 |

rebuild.py checks for each copy the `{`, `}` and partial-entry panic literals and the Location operand (5 literal checks
per copy, 15 in all); a flipped byte and a one-byte shift are rejected for each copy (6 negative controls). The entries
callees are recorded only (callee_extent_differs 3): the probe uses layout representatives for the key and value.

## Observations

- Same structure as RE-001-node115-l1map-debug-entries (0x4e03d60, 0x2e36800), with one difference: these bodies start
  `mov rbx, rsi; mov r14, [rdi]` (self is `&&L1Map`, dereferenced once) where the direct impl starts `mov r14, rsi; mov rbx, rdi`.
  The normalized disassembly of 0x2e36800 and 0x2d49a20 differs in 20 lines, all register pairing (offline.log control).
- The probe of that packet with `<&L1Map<Key, Signature> as Debug>::fmt` taken by address instead of the direct impl
  gives exactly these three bodies; nothing else in the source changed (probe.rs, frozen l1_map.rs copied unchanged).
- 0x25f7da0 formats key and value through 0x238a120 and 0x2d48580; 0x50ed620 and 0x50ed800 through 0x513b200 and
  0x53d4eb0 (static.py). All three iterate 96-byte rows (stride 0x60 in the fmt body).

## Inference

- `impl<T: Debug> Debug for &T` instantiated for three `L1Map<K, V>` types with 96-byte rows, the L1Map impl inlined.
  Attributed to foundation (base/src/l1_map) like the other L1Map Debug windows; the using component is not established.

## Not established

- The real key and value types of the three maps, and which components hold them.

## Files

- probe.rs: probe of RE-001-node115-l1map-debug-entries with the `&L1Map` instance; l1_map.rs: same frozen copy
  (sha256 in offline.log). rebuild.py: that packet's script with SELECT `<&T as core::fmt::Debug>::fmt`, new ids and label.
- static.py: RELATIVE slots, FDE extents, first instructions, entries callees. comparison.json, bodies.bin: stored result.
- offline.log: every command and output behind the numbers above.
