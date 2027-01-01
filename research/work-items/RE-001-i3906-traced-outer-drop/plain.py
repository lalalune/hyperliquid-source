"""Keep distinct Box::drop monomorphizations for the plain task."""
import json
import os
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

import replay as r

START, STAGE, SIZE = 0x15dc550, 0x15dcf40, 419
CELLS = (0x15e41c0, 0x15e5330)
DEST = dict(slow=r.SLOW, _rjem_sdallocx=r.FREE, panic_in_cleanup=r.PANIC,
            _Unwind_Resume=r.RESUME, reporter=0x15db990,
            report_box=0x15e7650, future_box=0x15e7680)
FIELDS = [(72, "slow"), (92, "_rjem_sdallocx"), (135, "_rjem_sdallocx"),
          (201, "_rjem_sdallocx"), (275, "_rjem_sdallocx"), (315, "slow"),
          (335, "_rjem_sdallocx"), (348, "reporter"), (366, "report_box"),
          (374, "_Unwind_Resume"), (388, "future_box"), (401, "reporter"),
          (409, "_Unwind_Resume"), (415, "panic_in_cleanup")]


def compile_model(split):
    shim = r.SHIM.read_bytes()
    r.require(r.digest(shim) == "b4a57ed778d6fa57398f2b1530db136956a633238fb1a5e30628b3ecd24586c4", "shim")
    args = [*r.FLAGS, "-Csymbol-mangling-version=v0", r.COLD+"50"]
    env = os.environ.copy()
    if split:
        env["RUSTC_BOOTSTRAP"] = "1"
        args.append("-Zmerge-functions=disabled")
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        (d / "app.rs").write_bytes((r.HERE / "plain.rs").read_bytes())
        (d / "jem_shim.rs").write_bytes(shim)
        subprocess.run([*args, "app.rs"], cwd=d, env=env, check=True)
        obj = r.Object((d / "app.o").read_bytes())
    funcs = list(obj.functions())
    (names, sec, off, size), = [f for f in funcs if "5outer0" in f[0][0]]
    body, fields = obj.body(sec, off, size)
    rel = [(p, t, obj.symbol(j), a) for p, (t, j, a) in sorted(obj.relocations(sec).items())]
    r.require(fields == tuple((p, 4) for p, _ in FIELDS), "field extent")
    boxes = {}
    for p, _, name, _ in rel:
        if p not in (366, 388):
            continue
        (_, s, i, n), = [f for f in funcs if name in f[0]]
        b, f = obj.body(s, i, n)
        r.require(n == 43 and f == ((38, 4),), "box helper")
        ((k, j, a),) = obj.relocations(s).values()
        r.require((k, obj.symbol(j), a) == (9, "_rjem_sdallocx", -4), "allocator")
        boxes[name] = (b, obj.frame(s, i))
    return names[0], body, rel, obj.frame(sec, off), boxes


def check_frame(f, target, padding):
    for k in ("range", "cie", "personality", "lsda", "sites", "types", "filters"):
        r.require(f[k] == target[k], k)
    r.require(f["cfa"] == target["cfa"] + bytes(padding), "CFA padding")


def key(name):
    if "3Box" in name and "6FnOnce" in name and "6String" in name:
        if "13drop_in_place" in name:
            return "reporter"
        if "4Drop4drop" in name:
            return "report_box"
    if "3Box" in name and "6Future" in name and "4Drop4drop" in name:
        return "future_box"
    return r.label(name)


def place(raw, rel, target):
    r.require(len(raw) == len(target) == SIZE, "complete symbol")
    code = bytearray(raw)
    bound = {}
    for (p, t, name, a), (expected, role) in zip(rel, FIELDS, strict=True):
        va = DEST[role]
        got = va in (r.FREE, r.SLOW, r.PANIC)
        r.require(p == expected and t == (9 if got else 4) and a == -4, "RELA")
        r.require(key(name) == role and bound.setdefault(name, va) == va, "binding")
        op = (b"\xff\x25" if p == 275 else b"\xff\x15") if got else b"\xe8"
        r.require(raw[p-len(op):p+4] == op + bytes(4), "instruction")
        struct.pack_into("<i", code, p, va + a - (START + p))
    r.require(len(bound) == len(DEST) and code == target, "placement")
    return bytes(code)


def main():
    im = r.load_target()
    r.context(im, CELLS, START, STAGE)
    target = im.body(START, SIZE)
    _, folded, control, cf, cb = compile_model(False)
    name, raw, rel, frame, boxes = result = compile_model(True)
    r.require(result == compile_model(True), "two builds")
    r.require(raw == folded and len(cb) == 1 and len(boxes) == 2, "merge control")
    check_frame(cf, im.frame(START), 0)
    check_frame(frame, im.frame(START), 4)
    print("node #115", r.SHA256, "plain task", hex(START))
    print("control identical code but one symbol at +366 and +388")
    try:
        place(folded, control, target)
    except ValueError as e:
        r.require("binding" in str(e), "unexpected control failure")
    else:
        raise ValueError("folded operands accepted")
    placed = place(raw, rel, target)
    print(name, "raw", sum(a == b for a, b in zip(raw, target)),
          "fixed", SIZE-4*len(rel), "placed", len(placed))
    print("LSDA", frame["sites"], "four extra CFA nops")
    for p, t, s, a in rel:
        print(p, t, s, hex(DEST[key(s)]), a)
    for symbol, (b, f) in boxes.items():
        va = DEST[key(symbol)]
        check_frame(f, im.frame(va), 0)
        r.require(b[36:] == b"\xff\x25" + bytes(4) + b"\xc3", "tail transfer")
        code = b[:38] + struct.pack("<i", r.FREE - (va + 42)) + b[42:]
        r.require(code == im.body(va, 43), "helper")
        print(key(symbol), hex(va), r.digest(code), "43/43")
    rec = dict(target=r.SHA256, start=START, end=START+SIZE, symbol=name,
               raw=raw.hex(), raw_sha256=r.digest(raw), placed_sha256=r.digest(placed),
               bindings=DEST, relocations=rel, control=control, frame=frame,
               helpers=boxes)
    text = json.dumps(rec, indent=2, default=bytes.hex, sort_keys=True) + "\n"
    for fn, data in (("plain.bin", placed), ("plain.json", text.encode())):
        if sys.argv[1:] == ["--write"]:
            (r.HERE / fn).write_bytes(data)
        r.require((r.HERE / fn).read_bytes() == data, fn)


if __name__ == "__main__":
    main()
