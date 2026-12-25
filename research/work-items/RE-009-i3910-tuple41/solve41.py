"""Produce candidate bytes before any historical rows or held bytes enter the comparison."""
from pathlib import Path
import struct
import sys

import dispatch41
import format41
from model41 import ENTRIES, HERE, SHA, View, body, digest, encode, load, prediction_target, same


def link(a, model, dest):
    b = bytearray(body(model))
    field = model["field"]
    offset = field["offset"]
    struct.pack_into("<i", b, offset, dest+field["addend"]-(a+offset))
    return bytes(b)


def predict(v, compiler, source="compiler.json"):
    errors, routes = dispatch41.predict(v, compiler)
    formats, arguments = format41.predict(v, compiler, routes)
    same((len(errors), len(formats)), (9, 5))
    roles = {**errors, **formats}
    same(set(roles), set(ENTRIES), "incomplete assignment")
    out = bytearray()
    windows = []
    for a, n in ENTRIES.items():
        model, dest, tag = roles[a]
        b = link(a, model, dest)
        same(len(b), n, "input size")
        frame = v.frame(a, model)
        windows.append(dict(start=hex(a), length=n, offset=len(out), sha256=digest(b),
                            role=tag, symbol=model["symbol"], section=model["section"],
                            unit=model.get("unit", compiler["unit"]),
                            unplaced=model["sha256"], field=model["field"],
                            destination=hex(dest), frame=frame))
        out.extend(b)
    return dict(target=SHA, compiler=digest((HERE/source).read_bytes()), windows=windows,
                routes=routes, arguments=arguments, placed=digest(out)), bytes(out)


def main():
    folder = Path(sys.argv[1])
    t = prediction_target()
    same(digest(t.elf.data), SHA, "wrong target")
    if sys.argv[2:] == ["--eight"]:
        prediction, placed = predict(View(t, 0xcc), load("extra.json")["8"]["compiler"], "extra.json")
    else:
        same(sys.argv[2:], [])
        prediction, placed = predict(View(t, 0xcc), load("compiler.json")["main"])
    folder.mkdir()
    for rec in prediction["windows"]:
        print(rec["start"], rec["role"], rec["length"], rec["destination"], rec["sha256"])
    raw = encode(prediction)
    (folder/"placed.bin").write_bytes(placed)
    (folder/"prediction.json").write_bytes(raw)
    print("placed.bin", len(placed), digest(placed))
    print("prediction.json", len(raw), digest(raw))


if __name__ == "__main__":
    main()
