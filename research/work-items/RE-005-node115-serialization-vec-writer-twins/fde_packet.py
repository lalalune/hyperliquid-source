"""Shared checks for relocation-qualified rebuilds of single #115 FDEs (parsed as data, never executed).

Each compiled function is compared with the complete target .eh_frame FDE. Every relocation field is then
resolved in #115 and checked:
  calls, GOT    one destination per compiled callee, distinct callees at distinct destinations, and the
                destination the packet names for callees listed under "callees"
  jump tables   every compiled entry offset equals the target entry offset
  other data    read-only bytes without relocations must be equal; anything else is listed as unchecked
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0", "-Awarnings"]
PC32, PLT32, GOT = 2, 4, (9, 41, 42)
UNWIND_RESUME = 0x63f0a50  # no FDE of its own in the index


def check(ok, msg):
    if not ok:
        raise SystemExit("FAIL: " + msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.d = (ROOT / TARGET).read_bytes()
        check(sha(self.d) == SHA256, "target SHA-256")
        secs = sections(self.d)
        self.secs = [s for s in secs if s["type"] != 8 and s["address"]]
        self.ends = {r["start"]: r["end"] for r in fde_extents(self.d)[1]}
        self.reg = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
        by = {s["name"]: s for s in secs}
        rela, sym, strs = by[".rela.dyn"], by[".dynsym"], by[".dynstr"]
        self.dyn = {}
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            off, info, add = struct.unpack_from("<QQq", self.d, pos)
            name = ""
            if info >> 32:
                n = strs["offset"] + struct.unpack_from("<I", self.d, sym["offset"] + 24 * (info >> 32))[0]
                name = self.d[n:self.d.index(b"\0", n)].decode()
            self.dyn[off] = (name, add)

    def at(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.d[o:o + n]
        raise SystemExit(f"FAIL: {va:#x} is not file backed")


class Obj:
    def __init__(self, data):
        self.data = data
        shoff, count = struct.unpack_from("<Q", data, 40)[0], struct.unpack_from("<H", data, 60)[0]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + 64 * i) for i in range(count)]
        tab = next(s for s in self.sh if s[1] == 2)
        strs = self.sh[tab[6]][4]
        self.syms = []
        for pos in range(tab[4], tab[4] + tab[5], 24):
            n, info, _, sec, value, size = struct.unpack_from("<IBBHQQ", data, pos)
            n += strs
            self.syms.append((data[n:data.index(b"\0", n)].decode(), info & 15, sec, value, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                self.rel[s[7]] = [struct.unpack_from("<QQq", data, p) for p in range(s[4], s[4] + s[5], 24)]

    def operand(self, code, sym, add):
        """Bytes and relocations of the data object a PC32 field of section `code` points at."""
        _, _, sec, value, size = sym
        if not 0 < sec < len(self.sh):
            return None
        s, base = self.sh[sec], value + add + 4
        end = value + size if size else s[5]
        rel = [dict(offset=o - base, kind=i & 0xffffffff, addend=a, own_code=self.syms[i >> 32][2] == code)
               for o, i, a in self.rel.get(sec, []) if base <= o < end]
        return dict(bytes=self.data[s[4] + base:s[4] + end].hex(), relocations=rel)

    def functions(self):
        for name, kind, sec, value, size in self.syms:
            if kind != 2 or not 0 < sec < len(self.sh) or not size:
                continue
            rel = []
            for off, info, add in self.rel.get(sec, []):
                if value <= off < value + size:
                    sym, k = self.syms[info >> 32], info & 0xffffffff
                    rel.append(dict(offset=off - value, width=4, kind=k, addend=add, symbol=sym[0] or "section",
                                    data=self.operand(sec, sym, add) if k == PC32 else None))
            o = self.sh[sec][4] + value
            yield name, self.data[o:o + size], rel


def rustc(*args, cwd):
    subprocess.run(["rustc", "+1.95.0", *FLAGS, *map(str, args)], check=True, capture_output=True, cwd=cwd)


def build_thin(harness, w):
    """The fork model as a one-CGU rlib, then a ThinLTO binary with w["units"] CGUs."""
    units = w["units"]
    cfg = [x for c in w.get("cfg", []) for x in ("--cfg", c)]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        rustc("--crate-type=rlib", "--crate-name=size_model", "-Cembed-bitcode=yes", "-Ccodegen-units=1", *cfg,
              "-o", tmp / "libsize_model.rlib", harness / w["lib"], cwd=tmp)
        rustc("--crate-type=bin", "--crate-name=app", "-Clto=thin", f"-Ccodegen-units={units}", "-Csave-temps", *cfg,
              "--extern", f"size_model={tmp}/libsize_model.rlib", "--out-dir", tmp, harness / w["prog"], cwd=tmp)
        return [f for o in sorted(tmp.glob("app.*.rcgu.o")) for f in Obj(o.read_bytes()).functions()]


def pick(funcs, w):
    rx = w["symbol"]
    hits = [f for f in funcs if re.search(rx, f[0])]
    check(len(hits) == 1, f"{len(hits)} compiled functions match {rx}")
    return hits[0]


def plain(rel):
    return [{k: r[k] for k in ("offset", "width", "kind", "addend", "symbol")} for r in rel]


def resolve_data(t, va, dest, d):
    if d and d["relocations"] and all(x["kind"] == PC32 and x["own_code"] for x in d["relocations"]):
        n = len(d["relocations"])
        check([x["offset"] for x in d["relocations"]] == list(range(0, 4 * n, 4)), "jump table shape")
        ours = [x["addend"] - x["offset"] for x in d["relocations"]]
        check([dest + e - va for e in struct.unpack(f"<{n}i", t.at(dest, 4 * n))] == ours, f"jump table {dest:#x}")
        return dict(jump_table_entries=n)
    if d and not d["relocations"]:
        b = bytes.fromhex(d["bytes"])
        check(t.at(dest, len(b)) == b, f"read-only data at {dest:#x}")
        return dict(equal_data_bytes=len(b))
    return dict(unchecked_data=True)


def resolve(t, w, rel, target):
    va, fwd, back, used, out = w["va"], {}, {}, set(), []
    for r in rel:
        dest = va + r["offset"] + 4 + struct.unpack_from("<i", target, r["offset"])[0]
        row = dict(offset=r["offset"], destination=hex(dest))
        out.append(row)
        if r["kind"] == PC32:
            row.update(resolve_data(t, va, dest, r["data"]))
            continue
        name, key = r["symbol"], dest
        check(r["addend"] == -4, "call/GOT addend")
        if r["kind"] in GOT:
            dyn, add = t.dyn[dest]
            check(not dyn or dyn == name, f"GOT {dest:#x} is {dyn}, compiled {name}")
            key = dyn or add
            row["got"] = dyn or hex(add)
        else:
            check(dest in t.ends or dest == UNWIND_RESUME, f"call destination {dest:#x} is not an FDE start")
        check(fwd.setdefault(name, key) == key, f"{name} has two destinations")
        check(back.setdefault(key, name) == name, f"{key} has two compiled callees")
        for rx, want in w.get("callees", {}).items():
            if re.search(rx, name):
                used.add(rx)
                check(key == want, f"{name} -> {key}, expected {want}")
        reg = t.reg.get(key)
        row["registered"] = reg["id"] if reg else None
    check(used == set(w.get("callees", {})), "every named callee is called")
    return out


def records(t, windows, get):
    recs, blob = [], b""
    for w in windows:
        name, body, rel = get(w)
        va = w["va"]
        size = t.ends[va] - va
        check(len(body) == size, f"{va:#x}: compiled {len(body)} B, FDE {size} B")
        target = t.at(va, size)
        c = compare(body, target, plain(rel))
        diff = c["non_relocation_difference_offsets"]
        check(c["relocation_qualified"], f"{va:#x}: non-relocation differences at {diff}")
        recs.append(dict(start=va, end=va + size, bytes=size, compiled_symbol=name, target_body_sha256=sha(target),
                         source_body_sha256=sha(body), source_offset=len(blob), source_length=size,
                         raw_equal_bytes=c["raw_equal_bytes"], non_relocation_bytes=c["non_relocation_bytes"],
                         relocations=plain(rel), operand_data=[r["data"] for r in rel],
                         destinations=resolve(t, w, rel, target)))
        blob += body
    return recs, blob


def _no_llvm_suffix(rel):
    """ThinLTO gives promoted local symbols a random .llvm.<n> suffix per build; the bodies do not change."""
    return [dict(x, symbol=re.sub(r"\.llvm\.\d+$", ".llvm", x["symbol"])) if "symbol" in x else x for x in rel]


def stable(rec):
    """Registry ids at destinations change as other work lands; they are informational."""
    return dict(rec, records=[dict(r, relocations=_no_llvm_suffix(r.get("relocations", [])), destinations=[{k: v for k, v in d.items() if k != "registered"}
                                                    for d in r["destinations"]]) for r in rec["records"]])


def main(doc, here, windows, negatives, build=build_thin):
    ap = argparse.ArgumentParser(description=doc, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    for f in ("--check", "--rebuild", "--write", "--negatives"):
        g.add_argument(f, action="store_true")
    a, t, cache = ap.parse_args(), Target(), {}
    rp, bp = here / "records.json", here / "bodies.bin"

    def compiled(w):
        key = json.dumps([w["lib"], w["prog"], w["units"], w.get("cfg", [])])
        if key not in cache:
            cache[key] = build(here / "harness", w)
        return pick(cache[key], w)

    def committed(blob, recs):
        def get(w):
            r = next(x for x in recs if x["start"] == w["va"])
            body = blob[r["source_offset"]:r["source_offset"] + r["source_length"]]
            return r["compiled_symbol"], body, [dict(x, data=d) for x, d in zip(r["relocations"], r["operand_data"])]
        return get

    old = json.loads(rp.read_text()) if rp.exists() else None
    if a.negatives:
        for label, w in negatives:
            _, body, rel = compiled(w)
            va = w["va"]
            size = t.ends[va] - va
            note = ""
            if len(body) == size:
                c = compare(body, t.at(va, size), plain(rel))
                check(not c["relocation_qualified"], label + " unexpectedly matches")
                n = len(c["non_relocation_difference_offsets"])
                note = f", {n} non-relocation bytes differ"
            print(f"NEGATIVE {label} vs {va:#x}: {len(body)} B (target {size} B){note}")
        blob = bytearray(bp.read_bytes())
        blob[0] ^= 1
        try:
            records(t, windows[:1], committed(bytes(blob), old["records"]))
        except SystemExit as e:
            print("NEGATIVE corrupted body rejected:", e)
        else:
            raise SystemExit("FAIL: corrupted body accepted")
        return
    recs, blob = records(t, windows, committed(bp.read_bytes(), old["records"]) if a.check else compiled)
    total = dict(windows=len(recs), bytes=len(blob), relocations=sum(len(r["relocations"]) for r in recs))
    new = dict(target=dict(path=TARGET, sha256=SHA256), rustc="1.95.0 (59807616e 2026-04-14)", flags=FLAGS,
               records=recs, total=total)
    if a.write:
        rp.write_text(json.dumps(new, indent=1) + "\n")
        bp.write_bytes(blob)
    else:
        check(stable(new) == stable(old) and blob == bp.read_bytes(), "outputs differ from the committed records")
    for r in recs:
        va, n, q, raw = r["start"], r["bytes"], r["non_relocation_bytes"], r["raw_equal_bytes"]
        k = len(r["relocations"])
        print(f"OK {va:#x} {n} B, {q}/{q} non-relocation bytes equal, {raw} raw-equal, {k} relocations")
        for d in r["destinations"]:
            print("   ", " ".join(f"{k}={v}" for k, v in d.items()))
    print("CHECK" if a.check else "REBUILD", "OK:", json.dumps(total))
