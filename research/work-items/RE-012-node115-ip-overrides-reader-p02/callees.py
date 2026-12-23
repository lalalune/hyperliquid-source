#!/usr/bin/env python3
"""List the direct and GOT callees of each saved window: the #115 callee and its FDE length beside the harness
callee symbol and its size. Usage: callees.py OBJDIR (the release/deps directory of run.py --build)."""
import collections, glob, importlib.util, json, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("ip_reader_run", HERE / "run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
census = run.census


def main(objdir):
    plan, saved = run.PLAN, json.loads((HERE / "census.json").read_text())
    sizes = {}
    for p in sorted(glob.glob(f"{objdir}/*.rcgu.o.rcgu.o")):
        for fn in census.Obj(p).funcs:
            sizes.setdefault(fn[0], len(fn[1]))
    t = census.Target()
    want = {w["symbol"] for w in saved["windows"]}
    fns = {}
    for p in run.objects(objdir, plan["crate"]):
        for fn in census.Obj(p).funcs:
            dn = census.demangle([fn[0]])[0]
            if dn in want:
                fns[dn] = (fn, p)
    equal = total = 0
    for w in saved["windows"]:
        fn, path = fns[w["symbol"]]
        name, body, rel = fn[:3]
        local = {(f[3], f[4]): f for f in census.Obj(path).funcs}
        print(f"window {w['start']:#x} {len(body)} B")
        rows = collections.Counter()
        for off, kind, sym, addend in rel:
            op = body[off - 2:off]
            if not (op[1] == 0xe8 or op == bytes([0xff, 0x15]) or op[1] == 0xe9):
                continue
            field = struct.unpack("<i", t.read(w["start"] + off, 4))[0]
            dest = w["start"] + off + 4 + field
            how = "direct"
            if kind in census.GOT:
                dest, how = t.rel.get(dest), "got"
            tsize = t.fde.get(dest, 0) - dest if dest in t.fde else None
            cname = sym.name
            if sym["st_info"]["type"] == "STT_SECTION" and (sym["st_shndx"], addend + 4) in local:
                cname = local[(sym["st_shndx"], addend + 4)][0]
            ours = sizes.get(cname)
            rows[(how, hex(dest) if dest else None, tsize, ours, census.demangle([cname])[0][:110])] += 1
        for (how, dest, tsize, ours, dn), n in sorted(rows.items(), key=lambda r: str(r[0][1])):
            ok = tsize == ours
            equal += ok
            total += 1
            print(f"  {how:6} {dest} x{n} target {tsize} ours {ours} {'equal' if ok else 'DIFF'}  {dn}")
    print(f"callees with equal size: {equal} of {total}")


if __name__ == "__main__":
    main(sys.argv[1])
