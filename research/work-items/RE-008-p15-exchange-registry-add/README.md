# RE-008-p15-exchange-registry-add: 0x369a3d0 (partial)

> Superseded: `RE-010-node115-exchange-registry-add-369a3d0` matches this function. The registered row now points there; this packet stays as the record of
> the earlier candidate.

Exchange registry add at 0x369a3d0 (175 bytes; owner table: component exchange). Issue 11389.

## Observed (node 115)
- Inserts the entry value (176 bytes at entry+0x00) under its id (entry+0xe8) into the by_id L1Map at
  self+0x58 and drops the result without drop glue. It then returns by_addr.insert(addr, val) for the L1Map
  at self+0x88, with addr = entry+0xf0 ([u8; 20]) and val = entry+0xb0 (56 bytes).
- Before the first call it keeps rcx = entry and r15 = entry+0xb0 (lea r15,[rcx+0xb0] after the addr copy).

## Rebuilt
harness/ (rustc 1.95.0, ThinLTO, prefixed jemalloc, CARGO_INCREMENTAL=0). The source shape that gives the
same length is a nested entry, Entry { v: V176, rest: Rest { val, id, addr } }, with
let id = x.rest.id; let addr = x.rest.addr; by_id.insert(id, x.v); by_addr.insert(addr, x.rest.val).
A flat Entry { v, val, id, addr } gives 191 to 239 bytes.

## Result: partial (unmatched same-extent candidate)
Same length (175 bytes). 126 of the 155 bytes outside the 20 relocation bytes are equal. The 29 differing
bytes (offsets 21 to 55) all come from one instruction: our build schedules lea r15,[rdx+0xb0] before the
id load, while node 115 schedules lea r15,[rcx+0xb0] after the addr copy. The rest is the same. See offline.log.
Variants that did not close it: destructuring forms, a let tuple, addr before id, a hoisted
&mut self.by_addr, and Rest/Entry without repr(C). Each gave 175 bytes with 2 to 8 differing lines, or more bytes.

Type names are stand-ins. The L1Map model is the same as in RE-008-p15-exchange-fill-side-check.
