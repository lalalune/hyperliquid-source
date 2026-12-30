"""MIT. RE-001 #3929. Bind two environment consumers to one dependency."""
import contextlib
import io
import json
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
prev = here.parent/"backtrace-dispatch"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    trace = runpy.run_path(str(prev/"check.py"))
p = trace["p"]
check, digest, b, w, builds, objects, native, prior, slot = (
    p[k] for k in "check digest b w builds objects native prior slot".split())
check(log.getvalue() == (prev/"offline.log").read_text(encoding="utf-8"), "capture replay")
print(p["pin"], digest(log.getvalue().encode()), p["rev"])


def place(a, fixes):
    row = w[a]
    symbol = row["label"].split()[-1]
    raw, fields = builds(objects, symbol)
    old = prior(row, len(raw))
    target = native(a)
    check(len(raw) == len(target), "extent")
    ref = row["relocations"]
    remaining = json.loads(Path(ref["path"]).read_text(encoding="utf-8"))
    for key in ref["pointer"]:
        remaining = remaining[key]
    pending = {f["offset"]: f for f in remaining}
    check(len(remaining) == len(pending) and pending.keys() == fixes.keys(), "baseline")
    out = bytearray(raw)
    for i, kind, name, add in fields:
        check(raw[i:i+4] == bytes(4), "RELA")
        if i in pending:
            f = pending.pop(i)
            expected, dest = fixes[i]
            check(name == expected and f["addend"] == add and f["width"] == 4
                  and kind == "R_X86_64_"+{2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[f["kind"]], "binding")
            struct.pack_into("<i", out, i, dest+add-a-i)
            origin = hex(dest)
        else:
            out[i:i+4] = old[i:i+4]
            origin = "prior"
        print(hex(a+i), i, kind, name, add, origin, out[i:i+4].hex())
    check(not pending and out == target, "full comparison")
    result = dict(id=row["id"], label=symbol, dependency="rust-std", target_sha256=p["pin"],
                  va=hex(a), file_offset=hex(a-4096), size=len(out), masks=[])
    for label, data in [("compiler", raw), ("prior", old), ("placed", out)]:
        result[label+"_sha256"] = digest(data)
        result[label+"_equal"] = sum(x == y for x,y in zip(data, target))
        if label != "prior":
            print(label, data.hex())
    for i, *_ in fields:
        bad = out.copy()
        bad[i] ^= 1
        check(bad != target, "field")
    check(out[:-1] != target and bytes([out[0]^1])+out[1:] != target, "opcode or extent")
    print("rejected", len(fields), "field flips, truncation, opcode flip")
    print(json.dumps(result, sort_keys=True))
    return out


lookup, cadence = 0x5c9a340, 0x14c4770
peers = {312:0x5c81950, 368:0x5c74b90, 382:0x5c78aa0}
p["extents"]({cadence: {"end": cadence+349}, lookup:w[lookup], **{a:w[a] for a in peers.values()}})
for a, folder in [(peers[312], "environment-lock"), (peers[382], "cstring-adapters")]:
    lines = (here.parent/folder/"offline.log").read_text(encoding="utf-8").splitlines()
    line, = [l for l in lines if l.startswith(w[a]["id"]+" prior differences")]
    check(bytes.fromhex(line.split()[-1]) == native(a), "linked peer")
    print(hex(a), digest(native(a)))
drop = peers[368]
check(prior(w[drop], len(native(drop))) == native(drop), "drop")
code = place(lookup, {i:(p["records"][a]["symbol"], a) for i,a in peers.items()})
check(code[34:41] == bytes.fromhex("4881fa7f010000") and code[41:43] == b"\x0f\x87"
      and 47+struct.unpack_from("<i", code, 43)[0] == 374, "383/384 branch")
check(code[295:300] == bytes.fromhex("4c39fa751f"), "interior NUL")
for caller, lea, site, key in [(cadence, 0x14c4779, 0x14c478a, b"LINER_FLUSH_PERIOD"),
                                (trace["capture"], 0x5c8afe1, 0x5c8aff1, b"RUST_LIB_BACKTRACE")]:
    body = b[lea-4096:site+6-4096]
    ptr = lea+7+struct.unpack_from("<i", body, 3)[0]
    check(body[:3] == bytes.fromhex("488d35") and b[ptr:ptr+18] == key, "key")
    check(body[-11:] == struct.pack("<BI2si", 186, len(key), b"\xff\x15", slot(lookup)-site-6), "call")
    print(hex(caller), hex(lea), body.hex(), hex(ptr), key.decode(), hex(site), hex(slot(lookup)))
    check(key.find(b"\0") == -1 and len(key) <= 383, "stack path")
    check(body[-4:] != struct.pack("<i", slot(lookup)+8-site-6), "adjacent slot")
fallback = b[0x14c4790-4096:0x14c47a4-4096]
check(fallback[:16] == bytes.fromhex("488b5c2428807c242000742ef30f7e05"), "tag test")
constant = 0x14c47a4+struct.unpack_from("<i", fallback, 16)[0]
check(b[constant:constant+8] == struct.pack("<d", 60), "period")
print(hex(0x14c4790), fallback.hex(), hex(constant), b[constant:constant+8].hex(), "60.0")
