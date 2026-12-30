#!/usr/bin/env python3
"""RE-006 order lifecycle rebuild: order lookup, cancel and peer-cancel bodies compared with node 115.

--generate  build book.rs with rustc 1.95.0, rewrite windows.json and bodies.bin
--verify    re-derive every window from bodies.bin and the target (default)
--rebuild   with --verify: rebuild book.rs and require the committed bodies and relocations again
--negative  run the corruption controls
--bindings  print the symbol to destination table recovered from the relocations
"""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = "node115-re006-p03life-"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"
FLAGS = ["-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "embed-bitcode=yes", "-A", "warnings"]
UNITS = "3"
PROFILE = ("rustc +1.95.0 --edition=2021 " + " ".join(FLAGS) + " -C relocation-model=pie -C codegen-units=" + UNITS
           + " --crate-type=rlib, then a bin with -C lto=thin -C save-temps (jemalloc-shaped global allocator, unresolved "
             "externs ignored, never run); bodies are the post-ThinLTO object sections")


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        if sha(self.data) != SHA:
            raise SystemExit("target SHA-256 mismatch")
        self.secs = [s for s in sections(self.data) if s["address"]]
        self.fde = {f["start"]: f["end"] for f in fde_extents(self.data)[1] if f["section"] == ".text"}
        self.dyn = {}
        by = {s["name"]: s for s in self.secs}
        syms, strs = by[".dynsym"]["offset"], by[".dynstr"]["offset"]
        for name in (".rela.dyn", ".rela.plt"):
            if name not in by:
                continue
            s = by[name]
            for p in range(s["offset"], s["offset"] + s["size"], 24):
                o, info, a = struct.unpack_from("<QQq", self.data, p)
                if info & 0xffffffff in (8, 37):
                    self.dyn[o] = "%#x" % a
                else:
                    n = strs + struct.unpack_from("<I", self.data, syms + 24 * (info >> 32))[0]
                    self.dyn[o] = self.data[n:self.data.index(bytes(1), n)].decode()

    def bytes(self, start, end):
        s = next(s for s in self.secs if s["name"] == ".text")
        o = s["offset"] + start - s["address"]
        return self.data[o:o + end - start]


def objects(blob):
    """(symbol, body, relocations with symbol names) for every function section."""
    shoff = struct.unpack_from("<Q", blob, 40)[0]
    num, strndx = struct.unpack_from("<HH", blob, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + 64 * i) for i in range(num)]

    def text(base, off):
        p = base + off
        return blob[p:blob.index(bytes(1), p)].decode()
    names = [text(sh[strndx][4], s[0]) for s in sh]
    symtab = next(s for s in sh if s[1] == 2)
    strtab = sh[symtab[6]][4]

    def symbol(i):
        n, _, _, shndx = struct.unpack_from("<IBBH", blob, symtab[4] + 24 * i)
        return text(strtab, n) if n else names[shndx]
    rela = {s[7]: s for s in sh if s[1] == 4}
    for i, s in enumerate(sh):
        if not names[i].startswith(".text.") or not s[2] & 4 or not s[5]:
            continue
        rels = []
        if i in rela:
            r = rela[i]
            for p in range(r[4], r[4] + r[5], 24):
                o, info, a = struct.unpack_from("<QQq", blob, p)
                rels.append({"offset": o, "width": 4, "kind": info & 0xffffffff, "addend": a, "symbol": plain(symbol(info >> 32))})
        yield names[i][6:], blob[s[4]:s[4] + s[5]], sorted(rels, key=lambda x: x["offset"])


def plain(sym):
    """Symbol without hashes that depend on the crate metadata."""
    sym = re.sub(r"17h[0-9a-f]{16}E", "", sym)
    sym = re.sub(r"(\.llvm)\.\d+", r"\1", sym)
    return re.sub(r"(anon|alloc_|vtable)\.?[0-9a-f]{8,}", r"\1", sym)


def build(tmp):
    base = ["rustc", "+1.95.0", "--edition=2021"]
    ver = subprocess.run(base[:2] + ["--version"], capture_output=True, text=True, check=True).stdout.strip()
    if ver != TOOLCHAIN:
        raise SystemExit("unexpected toolchain: " + ver)

    def run(args):
        r = subprocess.run(args, capture_output=True, text=True, cwd=tmp)
        if r.returncode:
            raise SystemExit(r.stderr[-4000:])
    run(base + FLAGS + ["--crate-name", "book", "--crate-type=rlib", "-C", "relocation-model=pie",
                        "-C", "codegen-units=" + UNITS, str(HERE / "book.rs"), "--out-dir", tmp])
    main_rs = Path(tmp) / "main.rs"
    main_rs.write_text("fn main() { std::hint::black_box(book::KEEP); }" + chr(10), encoding="utf-8")
    run(base + FLAGS + ["--crate-type=bin", "--extern", "book=" + tmp + "/libbook.rlib", "-L", "dependency=" + tmp,
                        "-C", "lto=thin", "-C", "save-temps", "--emit=obj,link",
                        "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", str(main_rs), "--out-dir", tmp])
    out = {}
    for p in sorted(Path(tmp).glob("main.book.*.rcgu.o")):
        for sym, body, rels in objects(p.read_bytes()):
            m = re.search(r"_t([0-9a-f]{7})17h[0-9a-f]{16}E$", sym)
            if m:
                out[int(m.group(1), 16)] = (plain(sym), body, rels)
    return out


def clean(rels):
    return [{k: r[k] for k in ("offset", "width", "kind", "addend")} for r in rels]


def bindings(t, windows, relocations):
    """Decode every relocated field of the target. A symbol named for an FDE must decode to that FDE."""
    table, problems = {}, []
    for w, rels in zip(windows, relocations):
        tb = t.bytes(w["start"], w["end"])
        for r in rels:
            a = w["start"] + r["offset"] + struct.unpack_from("<i", tb, r["offset"])[0] - r["addend"]
            m = re.search(r"_t([0-9a-f]{7})$", r["symbol"])
            if m and a != int(m.group(1), 16):
                problems.append("%s+%#x: %s decodes to %#x" % (w["id"], r["offset"], r["symbol"], a))
            dest = "%#x" % a + (" -> " + t.dyn.get(a, "?") if r["kind"] in (9, 41, 42) else "")
            starts = table.setdefault(r["symbol"], {}).setdefault(dest, [])
            if "%#x" % w["start"] not in starts:
                starts.append("%#x" % w["start"])
    return table, problems


def check(t, w, rels, bodies):
    if t.fde.get(w["start"]) != w["end"]:
        return "not a complete FDE"
    src = w["source"]
    body = bodies[src["offset"]:src["offset"] + w["end"] - w["start"]]
    if sha(body) != src["body_sha256"]:
        return "source body digest"
    tb = t.bytes(w["start"], w["end"])
    if sha(tb) != w["target_body_sha256"]:
        return "target body digest"
    return None if compare(body, tb, clean(rels))["relocation_qualified"] else "bytes differ outside relocation fields"


def generate():
    t = Target()
    names = json.loads((HERE / "functions.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        built = build(tmp)
    windows, relocs, records, bodies = [], [], [], bytearray()
    for start in sorted(built):
        sym, body, rels = built[start]
        end, key = t.fde[start], "%#x" % start
        if len(body) != end - start or key not in names:
            print("SKIP %s target %d built %d" % (key, end - start, len(body)))
            continue
        tb = t.bytes(start, end)
        w = {"id": PREFIX + "%x" % start, "label": names[key] + " (RE-006 order lifecycle rebuild)",
             "component": "orderbook", "target": "node115", "start": start, "end": end, "target_body_sha256": sha(tb),
             "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": len(bodies), "body_sha256": sha(body)},
             "source_kind": "first-party rebuild",
             "boundary_basis": "Complete .eh_frame .text FDE matched to an independently authored rustc 1.95.0 ThinLTO rebuild (RE-006)",
             "evidence": REL + "/README.md",
             "relocations": {"path": REL + "/windows.json", "pointer": ["relocations", len(windows)]}}
        bad = check(t, w, rels, bytes(bodies) + body)
        if bad:
            print("SKIP %s %s" % (key, bad))
            continue
        bodies += body
        windows.append(w)
        relocs.append(rels)
        records.append({"id": w["id"], "compiled_symbol": sym, "bytes": len(body), "relocations": len(rels),
                        "raw_equal_bytes": compare(body, tb, clean(rels))["raw_equal_bytes"]})
    doc = {"schema_version": 1, "work_item": HERE.name, "target": {"path": TARGET, "sha256": SHA}, "toolchain": TOOLCHAIN,
           "profile": PROFILE, "window_prefix": PREFIX, "source_sha256": sha((HERE / "book.rs").read_bytes()),
           "summary": {"windows": len(windows), "bytes": sum(r["bytes"] for r in records),
                       "raw_equal_bytes": sum(r["raw_equal_bytes"] for r in records), "bodies_sha256": sha(bytes(bodies))},
           "windows": windows, "relocations": relocs, "records": records}
    (HERE / "bodies.bin").write_bytes(bytes(bodies))
    (HERE / "windows.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")
    print("GENERATED %(windows)d windows, %(bytes)d B, %(raw_equal_bytes)d raw-equal" % doc["summary"])


def load():
    return json.loads((HERE / "windows.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()


def verify(rebuild=False, quiet=False, t=None, doc=None, bodies=None):
    t = t or Target()
    if doc is None:
        doc, bodies = load()
    if doc["target"]["sha256"] != SHA or sha(bodies) != doc["summary"]["bodies_sha256"]:
        raise ValueError("packet digest mismatch")
    if doc["source_sha256"] != sha((HERE / "book.rs").read_bytes()):
        raise ValueError("windows.json was generated from another book.rs")
    last = 0
    for i, (w, rels) in enumerate(zip(doc["windows"], doc["relocations"], strict=True)):
        if w["start"] < last or w["relocations"]["pointer"] != ["relocations", i]:
            raise ValueError("window order")
        last = w["end"]
        bad = check(t, w, rels, bodies)
        if bad:
            raise ValueError("%s: %s" % (w["id"], bad))
    table, problems = bindings(t, doc["windows"], doc["relocations"])
    if problems or table != json.loads((HERE / "bindings.json").read_text(encoding="utf-8")):
        raise ValueError("call or data bindings differ from bindings.json " + "; ".join(problems))
    if rebuild:
        with tempfile.TemporaryDirectory() as tmp:
            built = build(tmp)
        for w, rels in zip(doc["windows"], doc["relocations"]):
            src = w["source"]
            if built[w["start"]][1:] != (bodies[src["offset"]:src["offset"] + w["end"] - w["start"]], rels):
                raise ValueError("%s: rebuild differs" % w["id"])
    s = doc["summary"]
    if not quiet:
        for w, r in zip(doc["windows"], doc["records"]):
            print("OK %#x..%#x %5d B raw-equal %5d relocations %2d %s" % (w["start"], w["end"], r["bytes"], r["raw_equal_bytes"], r["relocations"], r["compiled_symbol"]))
        print("VERIFIED %d windows, %d B, %d raw-equal, 0 differences outside relocation fields%s"
              % (s["windows"], s["bytes"], s["raw_equal_bytes"], ", rebuild identical" if rebuild else ""))
    return s


def negative():
    t = Target()
    doc, bodies = load()

    def rejected(change):
        d, b = json.loads(json.dumps(doc)), bytearray(bodies)
        change(d, b)
        try:
            verify(quiet=True, t=t, doc=d, bodies=bytes(b))
        except ValueError:
            return True
        return False

    def flip(d, b):
        b[0] ^= 1
        d["summary"]["bodies_sha256"] = sha(bytes(b))
        w = d["windows"][0]
        w["source"]["body_sha256"] = sha(bytes(b[:w["end"] - w["start"]]))

    def shift(d, b):
        d["windows"][0]["start"] += 1

    def drop(d, b):
        d["relocations"][0].pop()

    def rebind(d, b):
        for rels in d["relocations"]:
            for r in rels:
                r["symbol"] = r["symbol"].replace("cancel_t58e0280", "cancel_t58e0fa0")

    def digest(d, b):
        d["target"]["sha256"] = "0" * 64

    def unknown(d, b):
        d["relocations"][0][0]["symbol"] = "nobody"
    names = {"non-relocation byte flipped": flip, "FDE start shifted": shift, "relocation dropped": drop,
             "recursive callee renamed to the sibling instance": rebind, "target digest changed": digest, "unknown callee symbol": unknown}
    bad = [n for n, c in names.items() if not rejected(c)]
    for n in names:
        print("%s: %s" % ("ACCEPTED" if n in bad else "rejected", n))
    if bad:
        raise SystemExit("negative control accepted")


def main():
    p = argparse.ArgumentParser()
    for f in ("generate", "verify", "rebuild", "negative", "bindings"):
        p.add_argument("--" + f, action="store_true")
    a = p.parse_args()
    if a.generate:
        generate()
    elif a.negative:
        negative()
    elif a.bindings:
        doc, _ = load()
        table, problems = bindings(Target(), doc["windows"], doc["relocations"])
        print(json.dumps(table, indent=1, sort_keys=True))
        if problems:
            raise SystemExit("; ".join(problems))
    else:
        verify(a.rebuild)


if __name__ == "__main__":
    main()
