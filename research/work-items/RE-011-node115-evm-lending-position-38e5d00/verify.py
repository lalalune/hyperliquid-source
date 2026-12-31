"""Static comparison of rustc-built 0x0811 lending position callback with node #115 FDE 0x121fb90.

No captured binary or rebuilt machine code is executed.

verify.py             replay: check records.json, bodies.bin, and dispatch row against node #115
verify.py --rebuild   run two independent clean offline builds, require determinism and recorded bodies
verify.py --write     rebuild and rewrite records.json and bodies.bin
verify.py --controls  replay with negative/corruption controls (full non-reloc byte sweep + structural)
"""
import copy
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare as fixed_compare  # noqa: E402

ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
KINDS = {
    2: "PC32",
    4: "PLT32",
    9: "GOTPCREL",
    19: "TLSGD",
    22: "GOTTPOFF",
    23: "TPOFF32",
    41: "GOTPCRELX",
    42: "REX_GOTPCRELX",
}
DOC = json.loads((HERE / "cases.json").read_text())


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def need(ok, *what):
    if not ok:
        raise SystemExit("REJECT " + " ".join(map(str, what)))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def uleb(b, i):
    v = s = 0
    while True:
        v |= (b[i] & 127) << s
        s += 7
        i += 1
        if b[i - 1] < 128:
            return v, i


LIB = [
    re.compile(x)
    for x in (
        r"(?:^|/)(library)()/(.+)$",
        r"(?:^|/)([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[^/]*)/(.+)$",
        r"(?:^|/)z_vendor/([A-Za-z0-9_-]+)()/(.+)$",
        r"/checkouts/([^/]+?)-[0-9a-f]{16}/([0-9a-f]+)/(.+)$",
    )
]


def library(path):
    return next((m.groups() for m in (x.search(path) for x in LIB) if m), None)


def fde_parts(sec, at):
    n, cie = struct.unpack_from("<II", sec, at)
    c = at + 4 - cie
    aug = sec[c + 9 : sec.index(0, c + 9)].decode()
    ln, i = uleb(sec, at + 16)
    return sec[i + ln : at + 4 + n].rstrip(b"\0"), i, ln, aug


class Obj:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        (off,) = struct.unpack_from("<Q", b, 40)
        n, x = struct.unpack_from("<HH", b, 60)
        n = n or struct.unpack_from("<Q", b, off + 32)[0]
        x = x if x != 0xFFFF else struct.unpack_from("<I", b, off + 40)[0]
        self.sh = [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]
        self.names = [self.s(self.sh[x][4] + s[0]) for s in self.sh]
        t = next(i for i, s in enumerate(self.sh) if s[1] == 2)
        st = self.sh[self.sh[t][6]][4]
        wide = next((s for s in self.sh if s[1] == 18), None)
        self.syms = []
        for k in range(self.sh[t][5] // 24):
            a, info, _, ndx, val, size = struct.unpack_from("<IBBHQQ", b, self.sh[t][4] + 24 * k)
            if ndx == 0xFFFF and wide:
                (ndx,) = struct.unpack_from("<I", b, wide[4] + 4 * k)
            self.syms.append((self.s(st + a), info & 15, ndx, val, size))
        self.rel = {}
        for s in self.sh:
            if s[1] == 4:
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from("<QQq", b, s[4] + 24 * k)
                    self.rel.setdefault(s[7], []).append((o, inf & 0xFFFFFFFF, add, self.syms[inf >> 32]))
        self.starts = {(n, v): nm for nm, ty, n, v, z in self.syms if ty == 2 and z}
        self.unwind = {}
        for i, nm in enumerate(self.names):
            if nm == ".eh_frame":
                sec, at = self.data(i), 0
                r = {o: (add, sy) for o, _, add, sy in self.rel.get(i, [])}
                while at < len(sec):
                    ln, cie = struct.unpack_from("<II", sec, at)
                    if ln and cie:
                        add, sy = r[at + 8]
                        prog, a, al, aug = fde_parts(sec, at)
                        ld = None
                        if al:
                            la, ls = r[a]
                            ld = (ls[2], ls[3] + la)
                        self.unwind[sy[2], sy[3] + add] = (prog, ld, aug)
                    at += ln + 4

    def s(self, o):
        return self.b[o : self.b.index(0, o)].decode()

    def data(self, i):
        return b"" if self.sh[i][1] == 8 else self.b[self.sh[i][4] : self.sh[i][4] + self.sh[i][5]]

    def ref(self, sec, at):
        for o, k, add, sy in self.rel.get(sec, []):
            if o == at and k == 1 and 0 < sy[2] < len(self.sh):
                return sy[2], sy[3] + add
        return None

    def text(self, sec, at, n):
        b = self.data(sec)[at : at + n]
        return b.decode("utf-8", "replace") if len(b) == n else None

    def object(self, sec, at, size):
        p, b = self.ref(sec, at), self.data(sec)[at : at + size]
        if p and size in (16, 24) and self.names[p[0]].startswith(".rodata"):
            t = self.text(*p, struct.unpack_from("<Q", b, 8)[0])
            if t is not None and size == 24:
                return dict(
                    kind="location",
                    file=t.rstrip("\0").removeprefix(f"{ROOT}/"),
                    line=struct.unpack_from("<I", b, 16)[0],
                    column=struct.unpack_from("<I", b, 20)[0],
                )
            if t is not None:
                return dict(kind="text", text=t)
        if size >= 24 and (not p or self.sh[p[0]][2] & 4):
            n, al = struct.unpack_from("<QQ", b, 8)
            if al in (1, 2, 4, 8, 16, 32, 64):
                return dict(kind="vtable", size=n, align=al)
        return None

    def table(self, sec, at, end, fn, val):
        r = {o: (add, sy) for o, k, add, sy in self.rel.get(sec, []) if at <= o < end and k == 2}
        out = []
        for o in range(at, end, 4):
            if o not in r or r[o][1][2] != fn:
                break
            out.append(r[o][1][3] + r[o][0] - (o - at) - val)
        return out or None

    def funcs(self):
        lsda = sorted(l for _, l, _ in self.unwind.values() if l)
        for nm, ty, ndx, val, size in self.syms:
            if ty != 2 or not size or not 0 < ndx < len(self.sh):
                continue
            rel = []
            here = [x for x in sorted(self.rel.get(ndx, []), key=lambda x: x[0]) if val <= x[0] < val + size]
            into = {}
            for o, k, add, sy in here:
                if 0 < sy[2] < len(self.sh) and (not sy[0] or sy[1] == 3):
                    into.setdefault(sy[2], set()).add(sy[3] + add + 4)
            for o, k, add, sy in here:
                d = dict(
                    offset=o - val,
                    kind=k,
                    addend=add,
                    symbol=sy[0] or self.starts.get((sy[2], sy[3] + add + 4)) or self.names[sy[2]],
                )
                if (not sy[0] or sy[1] == 3) and k in (2, 4):
                    d["place"] = True
                if 0 < sy[2] < len(self.sh):
                    at = sy[3] + (add + 4 if not sy[0] or sy[1] == 3 else 0)
                    end = self.sh[sy[2]][5]
                    if self.names[sy[2]].startswith(".rodata"):
                        tb = (
                            self.table(sy[2], at, min([x for x in into.get(sy[2], ()) if x > at] + [end]), ndx, val)
                            if k == 2
                            else None
                        )
                        if tb:
                            d["table"] = tb
                        elif not any(at <= x[0] < at + (sy[4] or 1) for x in self.rel.get(sy[2], [])):
                            n = sy[4] or self.sh[sy[2]][9] or end - at
                            d["data"] = self.data(sy[2])[at : at + n].hex()
                    elif (
                        self.names[sy[2]].startswith(".data.rel.ro")
                        and (sy[4] or sy[1] == 3)
                        and add in (-4, 0, 4 * (k != 2) - 4)
                    ):
                        x = self.object(sy[2], at, sy[4] or end - at)
                        if x:
                            d["object"] = x
                rel.append(d)
            prog, ld, aug = self.unwind.get((ndx, val), (b"", None, ""))
            table = b""
            if ld:
                nxt = [x[1] for x in lsda if x[0] == ld[0] and x[1] > ld[1]]
                table = self.data(ld[0])[ld[1] : min(nxt or [self.sh[ld[0]][5]])]
            yield nm, dict(body=self.data(ndx)[val : val + size], rel=rel, cfi=prog, lsda=table, augmentation=aug)


class Node:
    def __init__(self, path=ELF):
        d = self.d = Path(path).read_bytes()
        need(sha(d) == SHA, "node digest")
        ph, sh = struct.unpack_from("<QQ", d, 32)
        (pn,) = struct.unpack_from("<H", d, 56)
        (n,) = struct.unpack_from("<H", d, 60)
        P = [struct.unpack_from("<IIQQQQQQ", d, ph + 56 * i) for i in range(pn)]
        self.seg = [(p[3], p[5], p[2]) for p in P if p[0] == 1]
        self.rel = {}
        S = [struct.unpack_from("<IIQQQQIIQQ", d, sh + 64 * i) for i in range(n)]
        for s in S:
            if s[1] == 4:
                y = S[s[6]]
                for k in range(s[5] // 24):
                    o, inf, add = struct.unpack_from("<QQq", d, s[4] + 24 * k)
                    if inf & 0xFFFFFFFF == 8:
                        self.rel[o] = add
                    elif inf >> 32:
                        (a,) = struct.unpack_from("<I", d, y[4] + 24 * (inf >> 32))
                        z = S[y[6]][4] + a
                        self.rel[o] = d[z : d.index(0, z)].decode()
        self.hdr = next(p[3] for p in P if p[0] == 0x6474E550)
        need(self.read(self.hdr, 4) == b"\x01\x1b\x03\x3b", "eh_frame_hdr encoding")
        (cnt,) = struct.unpack("<I", self.read(self.hdr + 8, 4))
        t = struct.unpack("<%di" % (2 * cnt), self.read(self.hdr + 12, 8 * cnt))
        self.fde = {self.hdr + a: self.hdr + b for a, b in zip(t[::2], t[1::2])}

    def read(self, a, n):
        for va, fs, off in self.seg:
            if va <= a and a + n <= va + fs:
                return self.d[off + a - va : off + a - va + n]
        need(False, "unmapped", hex(a))

    def object(self, a, want):
        if want["kind"] == "vtable":
            return dict(
                kind="vtable",
                size=struct.unpack("<Q", self.read(a + 8, 8))[0],
                align=struct.unpack("<Q", self.read(a + 16, 8))[0],
            )
        p = self.rel.get(a)
        need(isinstance(p, int), hex(a), "is not a relocated", want["kind"])
        n, line, col = struct.unpack("<QII", self.read(a + 8, 16))
        need(n < 1 << 16, hex(a), "length")
        t = self.read(p, n).decode("utf-8", "replace")
        return dict(kind="location", file=t.rstrip("\0"), line=line, column=col) if want["kind"] == "location" else dict(kind="text", text=t)

    def extent(self, va):
        at = self.fde[va]
        return struct.unpack("<I", self.read(at + 12, 4))[0]

    def func(self, va, lsda_len):
        need(va in self.fde, hex(va), "is not an FDE start")
        at = self.fde[va]
        n, cie = struct.unpack("<II", self.read(at, 8))
        base = at + 4 - cie
        sec = self.read(base, at + 4 + n - base)
        pc, size = struct.unpack_from("<iI", sec, at - base + 8)
        need(at + 8 + pc == va, "pc", hex(va))
        prog, a, al, aug = fde_parts(sec, at - base)
        table = b""
        lsda_va = None
        if al:
            (v,) = struct.unpack_from("<i", sec, a)
            if v:
                lsda_va = base + a + v
                table = self.read(lsda_va, lsda_len)
        return self.read(va, size), prog, table, aug, at, lsda_va


def tls_fields(body, src, rel):
    for r in rel:
        o = r["offset"]
        if r["kind"] == 22:
            r["relaxation"] = "gottpoff-ie-le"
        elif r["kind"] == 19:
            r["relaxation"] = "tlsgd-gd-ie" if body[o + 5 : o + 8] == b"\x48\x03\x05" else "tlsgd-gd-le"
        elif r["kind"] == 23:
            r["tls_offset"] = struct.unpack_from("<i", body, o)[0] - r["addend"]


def tls_offset(node, va, body, r):
    o = r["offset"]
    if r["kind"] == 23:
        return r["tls_offset"]
    if r["kind"] == 22:
        return struct.unpack_from("<i", body, o)[0]
    (v,) = struct.unpack_from("<i", body, o + 8)
    if r["relaxation"] == "tlsgd-gd-le":
        return v
    return struct.unpack("<q", node.read(va + o + 12 + v, 8))[0]


def same_object(a, b):
    if a["kind"] != "location":
        return a == b
    x, y = library(a["file"]), library(b["file"])
    if not x or not y:
        return x == y
    return (x[0], x[2], a["line"], a["column"]) == (y[0], y[2], b["line"], b["column"]) and (
        x[1] == y[1] or "" in (x[1], y[1])
    )


def bindings(case):
    return {**DOC.get("bindings", {}), **case.get("bindings", {})}


def bound(case, symbol):
    hit = {p: a for p, a in bindings(case).items() if re.search(p, symbol)}
    return (
        sorted({x for a in hit.values() for x in (a if isinstance(a, list) else [a])}),
        next((p for p, a in hit.items() if isinstance(a, list)), None),
    )


def resolve(node, va, body, r):
    (v,) = struct.unpack_from("<i", body, r["offset"])
    d = va + r["offset"] + v - (-4 if r.get("place") else r["addend"])
    if r["kind"] in (9, 41, 42):
        need(d in node.rel, hex(va), "field", r["offset"], "is not a relocated slot", hex(d))
        return node.rel[d], d
    return d, None


def verify_dispatch(node, disp=None):
    disp = disp if disp is not None else DOC["dispatch"]
    row_va = int(disp["row_va"], 16)
    slot_va = int(disp["slot_va"], 16)
    want_addr = bytes.fromhex(disp["precompile_address"])
    want_target = int(DOC["cases"][0]["address"], 16)
    need(node.read(row_va, 20) == want_addr, "dispatch precompile address", hex(row_va))
    need(node.rel.get(slot_va) == want_target, "dispatch slot target", hex(slot_va), node.rel.get(slot_va))
    need(node.fde.get(want_target) == int(disp["fde_va"], 16), "fde address", hex(want_target))


def compare(node, case, f, loose=False):
    va = int(case["address"], 16)
    body, cfi, lsda, aug, fde_va, lsda_va = node.func(va, len(f["lsda"]))
    need(fde_va == int(DOC["dispatch"]["fde_va"], 16), case["address"], "fde_va", hex(fde_va))
    need(lsda_va == int(DOC["dispatch"]["lsda_va"], 16), case["address"], "lsda_va", hex(lsda_va or 0))
    need(len(body) == len(f["body"]), case["address"], "length", len(body), len(f["body"]))
    rel = [dict(r) for r in f["rel"]]
    need(all(r["kind"] in KINDS for r in rel), case["address"], "relocation kind", sorted({r["kind"] for r in rel}))
    tls_fields(body, f["body"], rel)
    try:
        cmp = fixed_compare(f["body"], body, rel)
    except ValueError as e:
        need(False, case["address"], e)
    need(
        cmp["relocation_qualified"],
        case["address"],
        len(cmp["non_relocation_difference_offsets"]),
        "fixed bytes differ, first at",
        [hex(x) for x in cmp["non_relocation_difference_offsets"][:8]],
    )
    need((cfi, aug) == (f["cfi"], f["augmentation"]), case["address"], "unwind program")
    need(lsda == f["lsda"], case["address"], "exception table")
    fields, seen, owner, todo, by = [], {}, {}, [], {r["offset"]: r for r in rel}
    for r in rel:
        e = {k: r[k] for k in ("offset", "kind", "addend", "symbol", "place", "relaxation", "tls_offset") if k in r}
        paired = by.get(r["offset"] - 8)
        if r["kind"] in (19, 22, 23):
            e["target"] = t = "tls:%d" % tls_offset(node, va, body, r)
        elif paired and paired["kind"] == 19:
            e["target"] = t = "relaxed"
            fields.append(e)
            continue
        else:
            d, slot = resolve(node, va, body, r)
            e["target"] = t = d if isinstance(d, str) else hex(d)
            if slot:
                e["slot"] = hex(slot)
        if r.get("place") and r["addend"] != -4 and not e.get("slot") and r["symbol"].startswith(".data.rel.ro..Lanon."):
            e["start"] = t = hex(d - r["addend"] - 4)
        want, copies = ([], None) if {"data", "table", "object"} & set(r) else bound(case, r["symbol"])
        if "data" in r:
            c = bytes.fromhex(r["data"])
            need(slot is None and node.read(d, len(c)) == c, case["address"], "constant", t)
            e["data"] = r["data"]
        elif "table" in r:
            need(slot is None, case["address"], "jump table slot")
            for i, o in enumerate(r["table"]):
                need(d + struct.unpack("<i", node.read(d + 4 * i, 4))[0] == va + o, case["address"], "jump table", t, "entry", i)
            e["table"] = r["table"]
        elif "object" in r:
            x = node.object(d, r["object"])
            need(same_object(r["object"], x), case["address"], "constant", t, r["object"], x)
            e["object"] = r["object"]
            if x != r["object"]:
                e["node_object"] = x
        elif want != [t] and not (copies and t in want and owner.setdefault((copies, t), r["symbol"]) == r["symbol"]):
            need(loose, case["address"], "unbound" if not want else "binding", r["symbol"], want, t)
            todo.append((r["symbol"], want, t))
        if "data" not in r and "table" not in r and not r["symbol"].startswith("."):
            key = (r["symbol"], r["addend"] if r["kind"] in (2, 23) and "place" not in r else 0)
            if seen.setdefault(key, t) != t:
                need(loose, case["address"], r["symbol"], "has two addresses", seen[key], t)
                todo.append((r["symbol"], [seen[key]], t))
        fields.append(e)
    out = dict(
        address=case["address"],
        end=hex(va + len(body)),
        label=case["label"],
        symbol=case["symbol"],
        component=case["component"],
        bytes=len(body),
        raw_equal=cmp["raw_equal_bytes"],
        non_relocation_bytes=len(body) - len(fields) * 4,
        fields=fields,
        cfi=f["cfi"].hex(),
        lsda=f["lsda"].hex(),
        augmentation=f["augmentation"],
        fde_va=hex(fde_va),
        lsda_va=hex(lsda_va),
        target_body_sha256=sha(body),
        body_sha256=sha(f["body"]),
    )
    if case.get("dependency"):
        out["dependency"] = case["dependency"]
    if loose:
        out["open"] = todo
    return out


def builds():
    return DOC.get("builds") or {"main": DOC.get("build", {})}


def rebuild(name, suffix="run1", target_root=None):
    b = builds()[name]
    manifest = HERE / b.get("manifest", "harness/Cargo.toml")
    t = Path(target_root or os.environ.get("HLM_TARGET", ROOT / "work/hlm-target")) / HERE.name / f"{name}-{suffix}"
    t.mkdir(parents=True, exist_ok=True)
    toml = tomllib.loads(manifest.read_text())
    pkg = b.get("package") or toml["package"]["name"]
    stem = (b.get("target") or pkg).replace("-", "_")

    def files(*patterns):
        return sorted(
            {
                x
                for d in ("deps", "examples")
                for q in patterns
                for x in glob.glob(str(t / f"{TARGET_TRIPLE}/release/{d}/{q}"))
            }
        )

    def clean():
        for x in files("*.rcgu.*", f"{stem}-*", f"{stem}.*"):
            if os.path.isfile(x):
                os.remove(x)
        for x in glob.glob(str(t / f"{TARGET_TRIPLE}/release/deps/rustc??????")):
            shutil.rmtree(x, ignore_errors=True)

    clean()
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_NET_OFFLINE="true")
    if "JEMALLOC_OVERRIDE" not in env:
        if Path("/usr/lib/libjemalloc.so").is_file():
            env["JEMALLOC_OVERRIDE"] = "/usr/lib/libjemalloc.so"
        else:
            stub = t / "libjemalloc.so"
            stub.touch()
            env["JEMALLOC_OVERRIDE"] = str(stub)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    own = [f"-Ccodegen-units={b['units']}"] if b.get("units") else []
    r = subprocess.run(
        [
            "cargo",
            "+1.95.0",
            "rustc",
            "--release",
            "--offline",
            "--locked",
            "--target",
            TARGET_TRIPLE,
            "--manifest-path",
            str(manifest),
            "--target-dir",
            str(t),
            "-p",
            pkg,
            "-j4",
            *b.get("cargo", []),
            "--",
            "-A",
            "warnings",
            "-Csave-temps",
            "-Csymbol-mangling-version=v0",
            "-Clinker=true",
            *own,
            *b.get("flags", []),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=manifest.parent,
    )
    if r.returncode:
        at = r.stderr.find("\nerror")
        raise SystemExit("REJECT build failed\n" + r.stderr[max(at, 0) :][:6000])
    out, data, objects = {}, {}, {}
    for o in files("*.rcgu.o"):
        obj = Obj(o)
        for nm, f in obj.funcs():
            out.setdefault(nm, []).append(f)
        for nm, _, ndx, val, size in obj.syms:
            if nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith(".rodata"):
                data[nm] = obj.data(ndx)[val : val + size].hex()
            elif nm and size and 0 < ndx < len(obj.sh) and obj.names[ndx].startswith(".data.rel.ro"):
                objects[nm] = obj.object(ndx, val, size)
    for r in (r for l in out.values() for f in l for r in f["rel"]):
        if r["symbol"] in data and r["kind"] == 2 and r["addend"] == -4 and "table" not in r:
            r.setdefault("data", data[r["symbol"]])
        if objects.get(r["symbol"]) and r["addend"] == -4:
            r.setdefault("object", objects[r["symbol"]])
    return out


def basis(node, built, symbol, t):
    if not t.startswith("0x"):
        return "import"
    if int(t, 16) not in node.fde:
        return "static or table"
    n, out = node.extent(int(t, 16)), []
    for f in built.get(symbol, []):
        if len(f["body"]) != n:
            out.append("different body: %d bytes built, %d in the node" % (len(f["body"]), n))
            continue
        rel = [dict(r) for r in f["rel"]]
        body = node.read(int(t, 16), n)
        try:
            tls_fields(body, f["body"], rel)
            cmp = fixed_compare(f["body"], body, rel)
        except (ValueError, struct.error, IndexError):
            continue
        k = len(cmp["non_relocation_difference_offsets"])
        out.append("equal body" if not k else "same length, %d fixed bytes differ" % k)
    return "equal body" if "equal body" in out else out[0] if out else "not compiled by this harness"


def load():
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)
    blob = (HERE / "bodies.bin").read_bytes()
    out = []
    for m in rec["models"]:
        body = blob[m["source_offset"] : m["source_offset"] + m["bytes"]]
        need(sha(body) == m["body_sha256"], m["address"], "stored body")
        out.append(
            dict(
                body=body,
                rel=copy.deepcopy(m["fields"]),
                cfi=bytes.fromhex(m["cfi"]),
                lsda=bytes.fromhex(m["lsda"]),
                augmentation=m["augmentation"],
            )
        )
    need(len(blob) == sum(m["bytes"] for m in rec["models"]), "bodies length")
    return rec, out


def replay(node, rec, fs):
    verify_dispatch(node)
    need(len(DOC["cases"]) == len(rec["models"]), "case count")
    where = {}
    for c, m, f in zip(DOC["cases"], rec["models"], fs):
        r = compare(node, c, f)
        need(all(m[k] == v for k, v in r.items()), c["address"], "record")
        need(where.setdefault(c["address"], c) is c, c["address"], "listed twice")


def controls(node):
    structural = 0
    byte_flips = 0
    for i, c in enumerate(DOC["cases"]):
        rec, fs = load()
        base = fs[i]
        va = int(rec["models"][i]["address"], 16)
        hit = {k for r in base["rel"] for k in range(r["offset"], r["offset"] + 4)}
        free = [k for k in range(len(base["body"])) if k not in hit]
        # Full sweep: flipping any single non-relocation byte must fail.
        for k in free:
            f = copy.deepcopy(base)
            f["body"] = f["body"][:k] + bytes([f["body"][k] ^ 1]) + f["body"][k + 1 :]
            try:
                compare(node, c, f)
            except SystemExit:
                byte_flips += 1
            else:
                raise SystemExit(f"control accepted: non-reloc flip at {k:#x}")
        # Structural controls: missing reloc, swapped binding, corrupted LSDA, corrupted CFI, truncated body.
        # 1. Delete a relocation field whose bytes differ from target.
        f = copy.deepcopy(base)
        k = next(
            idx
            for idx, r in enumerate(f["rel"])
            if r["kind"] in (2, 4, 9, 41, 42) and f["body"][r["offset"] : r["offset"] + 4] != node.read(va + r["offset"], 4)
        )
        del f["rel"][k]
        # 2. Swap two distinct named symbol bindings.
        f_bind = copy.deepcopy(base)
        named = [r for r in f_bind["rel"] if not {"data", "table", "object"} & set(r) and r["kind"] in (2, 4, 9, 41, 42)]
        a = named[0]
        b = next(r for r in named if r["symbol"] != a["symbol"] and r["target"] != a["target"])
        a["symbol"], b["symbol"] = b["symbol"], a["symbol"]
        # 3. Corrupted LSDA.
        f_lsda = copy.deepcopy(base)
        f_lsda["lsda"] = f_lsda["lsda"][:-1] + bytes([f_lsda["lsda"][-1] ^ 1])
        # 4. Corrupted CFI.
        f_cfi = copy.deepcopy(base)
        f_cfi["cfi"] = f_cfi["cfi"][:-1] + bytes([f_cfi["cfi"][-1] ^ 1])
        # 5. Truncated body (-1 B).
        f_short = copy.deepcopy(base)
        f_short["body"] = f_short["body"][:-1]
        # 6. Shifted address (+1 B).
        c_shift = {**c, "address": hex(va + 1)}
        for name, case_arg, func_arg in (
            ("missing_field", c, f),
            ("swapped_binding", c, f_bind),
            ("corrupted_lsda", c, f_lsda),
            ("corrupted_cfi", c, f_cfi),
            ("truncated_body", c, f_short),
            ("shifted_address", c_shift, copy.deepcopy(base)),
        ):
            try:
                compare(node, case_arg, func_arg)
            except SystemExit:
                structural += 1
            else:
                raise SystemExit(f"control accepted: {name}")
    # 7. Wrong dispatch precompile address.
    bad_disp = {**DOC["dispatch"], "precompile_address": "00" * 18 + "0812"}
    try:
        verify_dispatch(node, bad_disp)
    except SystemExit:
        structural += 1
    else:
        raise SystemExit("control accepted: wrong_dispatch_addr")
    # 8. Wrong dispatch slot.
    bad_slot = {**DOC["dispatch"], "slot_va": "0x646e750"}
    try:
        verify_dispatch(node, bad_slot)
    except SystemExit:
        structural += 1
    else:
        raise SystemExit("control accepted: wrong_dispatch_slot")
    print(f"controls rejected: {structural} structural + {byte_flips} non-reloc byte flips")


def pick(built, c):
    hits = {f["body"]: f for nm, l in built.items() if re.search(c["symbol"], nm) for f in l}
    if len(hits) > 1:
        want = int(c["bytes"])
        hits = {b: f for b, f in hits.items() if len(b) == want}
    need(len(hits) == 1, c["symbol"], len(hits), "different bodies")
    return next(iter(hits.values()))


def main():
    node = Node()
    if "--rebuild" in sys.argv or "--write" in sys.argv:
        build_names = sorted({c.get("build", next(iter(builds()))) for c in DOC["cases"]})
        built_1 = {n: rebuild(n, suffix="run1") for n in build_names}
        built_2 = {n: rebuild(n, suffix="run2") for n in build_names}
        models, blob, referents = [], b"", {}
        for c in DOC["cases"]:
            bname = c.get("build", next(iter(builds())))
            want_len = node.extent(int(c["address"], 16))
            f1 = pick(built_1[bname], {**c, "bytes": want_len})
            f2 = pick(built_2[bname], {**c, "bytes": want_len})
            need(
                (f1["body"], f1["cfi"], f1["lsda"], f1["augmentation"], f1["rel"])
                == (f2["body"], f2["cfi"], f2["lsda"], f2["augmentation"], f2["rel"]),
                c["address"],
                "two-build determinism failed",
            )
            models.append(dict(compare(node, c, f1), source_offset=len(blob)))
            blob += f1["body"]
            for e in models[-1]["fields"]:
                if e["kind"] in (2, 4, 9, 41, 42) and not {"data", "table", "object"} & set(e) and e["target"] != "relaxed":
                    referents[e["symbol"], e["target"]] = basis(node, built_1[bname], e["symbol"], e["target"])
        doc = (
            json.dumps(
                dict(
                    target_sha256=SHA,
                    dispatch=DOC["dispatch"],
                    models=models,
                    referents=[dict(symbol=a, target=t, basis=v) for (a, t), v in sorted(referents.items())],
                ),
                indent=1,
            )
            + "\n"
        )
        if "--write" in sys.argv:
            (HERE / "records.json").write_text(doc)
            (HERE / "bodies.bin").write_bytes(blob)
        need(blob == (HERE / "bodies.bin").read_bytes(), "rebuilt bodies differ from bodies.bin")
        print("rebuilt", len(models), "bodies equal to bodies.bin (2 sequential builds identical, sha256=" + sha(blob) + ")")
    rec, fs = load()
    replay(node, rec, fs)
    for m in rec["models"]:
        print(
            m["address"],
            m["bytes"],
            "bytes",
            m["raw_equal"],
            "raw equal",
            m["non_relocation_bytes"],
            "non-reloc equal",
            len(m["fields"]),
            "fields",
            len(m["lsda"]) // 2,
            "lsda",
        )
    print("verified", len(rec["models"]), "functions", sum(m["bytes"] for m in rec["models"]), "bytes")
    if "--controls" in sys.argv:
        controls(node)


if __name__ == "__main__":
    main()
