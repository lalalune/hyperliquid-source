#!/usr/bin/env python3
"""Rebuild harness/ and compare the #115 address-map writer and the set writer it calls.

Uses the verifier and builder of RE-008-node115-staking-address-set-writers.

  verify.py            rebuild twice, compare, run every control
  verify.py --static   recheck the committed bytes and records only (no rustc)
  verify.py --write    rebuild, then rewrite bodies.bin and records.json
"""
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "staking_address_set_writers", HERE.parent / "RE-008-node115-staking-address-set-writers/verify.py")
w = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(w)
v, require = w.v, w.require
PC32, PLT32, GOTPCREL, HOST = v.PC32, v.PLT32, v.GOTPCREL, w.HOST
ARRAY, ARRAY_OWNED, BYTE, BYTE_OWNED = 0x3D50270, 0x3D50540, 0x3D517E0, 0x3D51450
SET, SEQ_END, SEQ_END_OWNED, LOCATION = 0x416D5B0, 0x41ACEA0, 0x41ACD70, 0x6481FF8
FREE = (GOTPCREL, "_rjem_sdallocx", v.SDALLOCX)

MAP_PLAN = [
    (0x9A, PLT32, "write_array_len", ARRAY, "write the number of rows"),
    (0xC4, GOTPCREL, "_rjem_malloc", w.MALLOC, "allocate the counting buffer"),
    (0x1F9, PLT32, "4next", 0x37C4880, "tree iterator step, rows"),
    (0x261, PLT32, "write_array_len", ARRAY, "write the pair header"),
    (0x2C1, PLT32, "serialize_element", 0x41CE7D0, "write the integer key"),
    (0x304, PLT32, "write_array_len", ARRAY, "write a delayed pair header"),
    (0x350, PLT32, "write_uint", BYTE, "write delayed bytes"),
    (0x37D, *FREE, "release the delayed bytes"),
    (0x3A7, PLT32, "collect_seq", SET, "write the address set"),
    (0x3CF, PLT32, "3end", 0x41D3F60, "finish the pair"),
    (0x44E, PLT32, "serialize_element", 0x41CED00, "write the integer key, counted"),
    (0x491, PLT32, "write_array_len", ARRAY_OWNED, "write a delayed pair header, counted"),
    (0x4D0, PLT32, "write_uint", BYTE_OWNED, "write delayed bytes, counted"),
    (0x4FD, *FREE, "release the delayed bytes, counted"),
    (0x59E, PLT32, "write_array_len", ARRAY_OWNED, "write the set length, counted"),
    (0x63F, GOTPCREL, "_rjem_malloc", w.MALLOC, "allocate the inner counting buffer"),
    (0x6C9, PLT32, "4next", w.NEXT, "tree iterator step, addresses"),
    (0x71D, GOTPCREL, "to_hex_raw", w.TO_HEX, "format an address"),
    (0x728, PLT32, "write_str", w.STR_OWNED, "write it"),
    (0x775, GOTPCREL, "to_hex_raw", w.TO_HEX, "format an address, inner count"),
    (0x785, PLT32, "write_str", w.STR_OWNED, "write it, inner count"),
    (0x7BF, PLT32, "3end", SEQ_END_OWNED, "finish the set, counted"),
    (0x7E7, PLT32, "3end", 0x41D4150, "finish the pair, counted"),
    (0x870, *FREE, "release the inner buffer, error"),
    (0x8BA, *FREE, "release the delayed bytes, counted error"),
    (0x998, *FREE, "release the delayed bytes, error"),
    (0x9B7, PLT32, "do_reserve_and_handle", 0x43BD910, "grow the counting buffer"),
    (0x9F8, PLT32, "3end", SEQ_END, "finish the sequence"),
    (0xA55, *FREE, "release the counting buffer, error"),
    (0xA71, PC32, "", LOCATION, "location of the overflow panic"),
    (0xA77, GOTPCREL, "panic_const_add_overflow", w.ADD_OVERFLOW, "address count overflow"),
    (0xA80, PC32, "", LOCATION, "location of the overflow panic"),
    (0xA86, GOTPCREL, "panic_const_add_overflow", w.ADD_OVERFLOW, "row count overflow"),
    (0xA98, GOTPCREL, "handle_error", w.HANDLE_ERROR, "allocation failure"),
    (0xAAA, GOTPCREL, "handle_error", w.HANDLE_ERROR, "allocation failure"),
    (0xB19, *FREE, "release an inner buffer, unwinding"),
    (0xB30, *FREE, "release the counting buffer, unwinding"),
    (0xB38, PLT32, "_Unwind_Resume", v.UNWIND, "resume unwinding")]

v.HERE = w.HERE = HERE
v.FUNCTIONS = {
    "write_address_map": (HOST, "", 0x4159450, 0x4159F8C, MAP_PLAN),
    "write_set": (HOST, "", SET, 0x416D864, w.plan(ARRAY, w.STR_BORROWED, SEQ_END)),
}
v.CALLEES = {(name, at): size for name, sizes in {
    "write_address_map": {0x9A: 713, 0x491: 291, 0x4D0: 901, 0x728: 532, 0x7BF: 298, 0x7E7: 324, 0x9F8: 446},
    "write_set": {0x9B: 713, 0x1CE: 532, 0x1FE: 446},
}.items() for at, size in sizes.items()}
MAP, SETS = "write_address_map", "write_set"
v.SOURCE_CONTROLS = [
    (MAP, *w.BUFFER), (SETS, *w.BUFFER),
    (MAP, "type Set = BTreeSet<super::K20>;", "type Set = Vec<super::K20>;"),
    (MAP, " + maps3::users(s.len() as u64)", ""),
    (MAP, *w.INLINE),
]


def writers(group):
    """The map writer is the only one with two tree iterators; the set writer is its callee."""
    bodies = {}
    for o in group:
        for symbol, kind, section, *_ in o.symbols:
            if kind == 2 and section and "collect_seq" in symbol:
                bodies.setdefault(symbol, []).append((o, symbol, *o.function(symbol)))
    maps = []
    for rows in bodies.values():
        names = {r[3] for r in rows[0][3]}
        if any("to_hex_raw" in n for n in names) and sum("btree" in n and "4next" in n for n in names) == 2:
            maps += rows
    require(len(maps) == 1, "one map writer")
    sets = {r[3] for r in maps[0][3] if "collect_seq" in r[3]}
    require(len(sets) == 1, "one set writer")
    rows = bodies[sets.pop()]
    require(len(rows) == 1, "one set writer body")
    return {MAP: maps[0], SETS: rows[0]}


w.writers = writers

if __name__ == "__main__":
    v.main()
