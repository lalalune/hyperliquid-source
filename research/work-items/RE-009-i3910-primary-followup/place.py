"""Withhold all 1,355 bytes, then assign each relocation from a compiled symbol and external evidence."""
from pathlib import Path
import struct
import sys

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-index-reference"))
from replay import require, digest
sys.path.insert(0, str(WORK/"RE-009-i3910-archive-private-placement"))
import predict as witness

ROLES = {
    "Timespec3now": "clock", "rocksdb_writebatch_create": "create", "14or_insert_with": "entry",
    "_rjem_malloc": "alloc", "_rjem_sdallocx": "free", "7row_key": "key", "3Utc3now": "utc",
    "6Writer5write": "writer", "16BlockAndReceiptsNt": "encode", "2io5error5Error": "io",
    "rocksdb_writebatch_put": "put", "rocksdb_writebatch_destroy": "destroy", "DBCommon": "write",
    "16BlockAndReceiptsE": "release", "raw_vec12handle_error": "oom", "_Unwind_Resume": "unwind",
    "panic_in_cleanup": "panic",
}


def predict(target, row, obj):
    # Strip comparator labels and destinations. Only these compiler attributes reach placement.
    fields = [(f["offset"], f["kind"], f["delta"], f["compiled"].get("function") or f["compiled"]["undefined"])
              for f in row["fields"]]
    start = int(row["start"], 16)
    require(len(obj) == row["bytes"] and digest(obj) == row["sha256"], "root compiler bytes")
    pool = witness.collect(target.elf, start, start+len(obj))
    require(all(a+len(body) <= start or start+len(obj) <= a for a, body in pool.items()), "held read")
    caller, edges, evidence = witness.bind(pool)
    require(caller == (4, start), "wrong entry")
    placed = bytearray(obj)
    fields_out = []
    for off, kind, delta, symbol in fields:
        role, = [r for k, r in ROLES.items() if k in symbol and (r != "release" or "drop_in_place" in symbol)]
        typ, dest = edges[role]
        require(kind == typ and delta == 0 and obj[off:off+4] == bytes(4), "field")
        require(obj[off-1] == 0xe8 if kind == 4 else obj[off-2:off] == b"\xff\x15", "instruction")
        struct.pack_into("<i", placed, off, dest-start-off-4)
        fields_out.append([off, role, kind, hex(dest)])
    require(len(fields_out) == 29 and {v[1] for v in fields_out} == set(ROLES.values()), "incomplete")
    return dict(fields=fields_out, evidence=evidence, sha256=digest(placed)), bytes(placed)
