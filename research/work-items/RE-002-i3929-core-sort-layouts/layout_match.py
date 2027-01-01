#!/usr/bin/env python3
"""Layout stand-in matcher for node #115 (shared by the RE-002-i3929-core-* packets).

Usage: layout_match.py PACKET_DIR [--build] [--match] [--write] [--register]

--build     clean ThinLTO build of PACKET_DIR/harness with rustc 1.95.0 into work/<packet>/target
--match     compare every function of the post-ThinLTO objects with every unregistered .text FDE
            of the same length; report accepted and rejected windows (needs a build)
--write     like --match, and store the accepted compiled bodies and records in the packet
--register  write the registry shard and evidence pins from the stored records

A window is accepted only when every byte outside the recorded four-byte relocation fields is equal
and every field passes one of these checks:
  function  the destination is an FDE start whose whole body equals the harness callee under the same
            rule (checked recursively, in any codegen-unit variant of the same instantiation); for a
            non-generic sysroot callee the body and one consistent address are checked, not its callees
  standin   the harness callee is an out-of-line stand-in from packet.json; the destination must be an
            FDE start and its identity stays unverified
  import    undefined in the harness: a dynamic import of the same name, or one consistent address per
            symbol over the whole packet
  data      the referenced constant has the same bytes, pointers followed
Verified fields are then placed as S + A - P, where S comes from this symbol map and, for GOT operands,
from the slot that #115 relocates to S. S is therefore derived from #115 matches, not from a linker run.
The captured binary is read, never executed.
"""
import bisect, csv, glob, hashlib, json, os, re, struct, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry

ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
KEYS = ("offset", "kind", "width", "addend")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def cstr(b, o):
    return b[o:b.index(b"\0", o)].decode()


def headers(b):
    off, = struct.unpack_from("<Q", b, 40)
    n, ss = struct.unpack_from("<HH", b, 60)
    sh = [struct.unpack_from("<IIQQQQIIQQ", b, off + 64 * i) for i in range(n)]
    return sh, [cstr(b, sh[ss][4] + s[0]) for s in sh]


class Target:
    def __init__(self):
        b = self.b = ELF.read_bytes()
        assert sha(b) == SHA
        self.sh, self.names = headers(b)
        sec = dict(zip(self.names, self.sh))
        self.rel = {}
        for nm in (".rela.dyn", ".rela.plt"):
            for k in range(sec[nm][5] // 24 if nm in sec else 0):
                o, i, a = struct.unpack_from("<QQq", b, sec[nm][4] + 24 * k)
                if i & 0xffffffff == 8:
                    self.rel[o] = a
                elif i >> 32:
                    st, = struct.unpack_from("<I", b, sec[".dynsym"][4] + 24 * (i >> 32))
                    self.rel[o] = cstr(b, sec[".dynstr"][4] + st)
        self.slot, got = {}, sec[".got"]
        for va, v in sorted(self.rel.items()):
            if got[3] <= va < got[3] + got[5]:
                self.slot.setdefault(v, []).append(va)
        self.plt, p = {}, sec[".plt"]
        for k in range(p[5] // 16):
            body = b[p[4] + 16 * k:p[4] + 16 * k + 16]
            if body[:2] == b"\xff\x25":
                d, = struct.unpack_from("<i", body, 2)
                nm = self.rel.get(p[3] + 16 * k + 6 + d)
                if isinstance(nm, str):
                    self.plt[p[3] + 16 * k] = nm
        self.fdes = {}

    def rd(self, va, n):
        for s in self.sh:
            if s[3] and s[1] != 8 and s[3] <= va < s[3] + s[5]:
                return self.b[s[4] + va - s[3]:s[4] + va - s[3] + n]
        return b""

    def load_fdes(self):
        with open(ROOT / "work/index/node-115-fde.tsv") as fh:
            self.fdes = {int(r["start_va"], 16): int(r["end_va"], 16)
                         for r in csv.DictReader(fh, delimiter="\t") if r["section"] == ".text"}


class Obj:
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        self.sh, self.sn = headers(b)
        self.rela, self.syms = {}, []
        for s in self.sh:
            if s[1] == 2:
                for k in range(s[5] // 24):
                    nm, info, _, shndx, v, z = struct.unpack_from("<IBBHQQ", b, s[4] + 24 * k)
                    self.syms.append((cstr(b, self.sh[s[6]][4] + nm), info % 16, shndx, v, z))
            elif s[1] == 4:
                self.rela.setdefault(s[7], []).extend(
                    struct.unpack_from("<QQq", b, s[4] + 24 * k) for k in range(s[5] // 24))
        self.func = {nm: (shndx, v, z) for nm, t, shndx, v, z in self.syms if t == 2 and 0 < shndx < 0xff00 and z}
        self.at = {(f[0], f[1]): nm for nm, f in self.func.items()}

    def body(self, nm):
        shndx, v, z = self.func[nm]
        o = self.sh[shndx][4] + v
        rels = [{"offset": r - v, "kind": i & 0xffffffff, "width": 4, "addend": a, "sym": i >> 32}
                for r, i, a in self.rela.get(shndx, []) if v <= r < v + z]
        return self.b[o:o + z], sorted(rels, key=lambda r: r["offset"])


class Matcher:
    def __init__(self, packet):
        self.packet = Path(packet).resolve()
        self.cfg = json.loads((self.packet / "packet.json").read_text())
        self.t = Target()
        self.target_dir = ROOT / "work" / self.packet.name / "target"
        self.funcs, self.bind, self.memo = {}, {}, {}

    def build(self):
        subprocess.run(["rm", "-rf", str(self.target_dir)], check=True)
        env = dict(os.environ, CARGO_TARGET_DIR=str(self.target_dir),
                   RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0")
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked"],
                       cwd=self.packet / "harness", env=env, check=True)

    def load(self):
        self.t.load_fdes()
        for p in sorted(glob.glob(str(self.target_dir / "release/deps/*.rcgu.o"))):
            if re.match(r"cs_bin-[0-9a-f]+\.", os.path.basename(p)):
                o = Obj(p)
                for nm in o.func:
                    self.funcs.setdefault(nm, o)
        assert self.funcs, "no objects; run --build"
        dem = demangle(list(self.funcs))
        self.group, self.kin = {}, {}
        self.sysroot = {nm for nm in self.funcs if "cs_" not in dem[nm] and "<" not in dem[nm]}
        for nm in sorted(self.funcs):
            self.group.setdefault(re.sub(r"\bcs_\w+::", "", dem[nm]), []).append(nm)
        for names in self.group.values():
            self.kin.update(dict.fromkeys(names, names))

    def same_function(self, nm, va):
        """Whole-body equality of a harness callee, in any of its codegen-unit variants.

        A call cycle holds if everything else does."""
        return any(self.same_body(n, va) for n in self.kin[nm])

    def same_body(self, nm, va):
        key = (nm, va)
        if key not in self.memo:
            self.memo[key] = True
            body, rels = self.funcs[nm].body(nm)
            ok = self.t.fdes.get(va) == va + len(body)
            ok = ok and compare(body, self.t.rd(va, len(body)), rels)["relocation_qualified"]
            saved = dict(self.bind)
            if nm in self.sysroot:
                self.memo[key] = ok and self.bind.setdefault(nm, va) == va
            else:
                self.memo[key] = ok and all(self.check(self.funcs[nm], va, r, {})[0] for r in rels)
            if not self.memo[key]:
                self.bind = saved
        return self.memo[key]

    def same_data(self, o, shndx, off, va, depth=0, size=None):
        s = o.sh[shndx]
        data = o.b[s[4] + off:s[4] + s[5]] if s[1] != 8 else bytes(s[5] - off)
        data = data[:size]
        tgt = self.t.rd(va, len(data))
        if not data or len(tgt) != len(data) or depth > 4:
            return False
        ptr = {r - off: (i, a) for r, i, a in o.rela.get(shndx, []) if off <= r < off + len(data)}
        mask = {k + j for k in ptr for j in range(8)}
        if any(x != y for k, (x, y) in enumerate(zip(data, tgt)) if k not in mask):
            return False
        for k, (i, a) in ptr.items():
            nm, t, sx, v, z = o.syms[i >> 32]
            dest = self.t.rel.get(va + k)
            if i & 0xffffffff != 1 or dest is None:
                return False
            if 0 < sx < 0xff00 and not o.sh[sx][2] & 4:
                ok = isinstance(dest, int) and self.same_data(o, sx, v + a, dest, depth + 1, self.extent(data, k, ptr))
            else:
                fn = o.at.get((sx, v + a)) if 0 < sx < 0xff00 else nm
                ok = isinstance(dest, int) and self.same_function(fn, dest) if fn in self.funcs else self.imported(nm, dest)
            if not ok:
                return False
        return True

    @staticmethod
    def extent(data, k, ptr):
        """Length word of a (pointer, length) pair; None compares to the end of the section."""
        if k + 16 > len(data) or k + 8 in ptr:
            return None
        return struct.unpack_from("<Q", data, k + 8)[0] or None

    def imported(self, nm, dest):
        dest = self.t.plt.get(dest, dest)
        if isinstance(dest, str):
            return dest == nm
        known = self.cfg.get("known_imports", {}).get(nm)
        if known is not None and int(known, 16) != dest:
            return False
        return self.bind.setdefault(nm, dest) == dest

    def check(self, o, va, r, out):
        """Return (accepted, class); fill out with the symbol, destination and GOT slot."""
        nm, t, shndx, v, z = o.syms[r["sym"]]
        p = va + r["offset"]
        dest, slot = p + struct.unpack("<i", self.t.rd(p, 4))[0] - r["addend"], None
        if r["kind"] in (9, 41, 42):
            dest, slot = self.t.rel.get(dest), dest
        out.update(symbol=nm, dest=dest, slot=slot)
        if dest is None or r["kind"] not in (2, 4, 9, 41, 42):
            return False, "kind"
        if 0 < shndx < 0xff00 and nm not in self.funcs:
            if o.sh[shndx][2] & 4:
                nm = out["symbol"] = o.at.get((shndx, v), nm)
            else:
                skip = r["addend"] + 4 if slot is None else 0
                out.update(symbol=nm or o.sn[shndx])
                return isinstance(dest, int) and self.same_data(o, shndx, v + skip, dest + skip), "data"
        if nm in self.funcs:
            if not isinstance(dest, int):
                return False, "function"
            if any(re.search(q, nm) for q in self.cfg.get("standins", [])):
                return dest in self.t.fdes, "standin"
            return self.same_function(nm, dest), "function"
        return self.imported(nm, dest), "import"

    def match(self, write):
        pre = self.cfg["prefix"]
        iv = sorted((w["start"], w["end"]) for w in load_registry(ROOT)["windows"]
                    if w["target"] == "node115" and not w["id"].startswith(pre))
        st = [s for s, e in iv]
        by, other = {}, {int(s, 16) for s in self.cfg.get("exclude_starts", [])}
        for s, e in self.t.fdes.items():
            if s in other:
                continue
            i = bisect.bisect_left(st, e)
            if not any(iv[j][1] > s for j in range(max(0, i - 64), i)):
                by.setdefault(e - s, []).append(s)
        only, skip = re.compile(self.cfg.get("functions", ".")), self.cfg.get("exclude")
        best, rejected = {}, {}
        for nm in sorted(self.funcs):
            if not only.search(nm) or (skip and re.search(skip, nm)):
                continue
            o = self.funcs[nm]
            body, rels = o.body(nm)
            if len(body) < self.cfg.get("minimum_bytes", 32):
                continue
            for s in by.get(len(body), []):
                tgt = self.t.rd(s, len(body))
                if body[:1] != tgt[:1] or not compare(body, tgt, rels)["relocation_qualified"]:
                    continue
                rows, bad, saved = [], [], dict(self.bind)
                for r in rels:
                    d = {}
                    ok, cls = self.check(o, s, r, d)
                    rows.append({k: r[k] for k in KEYS} | d | {"class": cls})
                    if not ok:
                        to = d["dest"]
                        bad.append("%s %s -> %s" % (cls, d["symbol"], hex(to) if isinstance(to, int) else to))
                if bad:
                    self.bind = saved
                    rejected.setdefault(s, (nm, bad))
                    continue
                n = sum(r["class"] == "standin" for r in rows)
                if s not in best or (-n, len(rows)) > best[s][0]:
                    best[s] = ((-n, len(rows)), nm, body, rows)
        blob, placed, recs, at = b"", b"", [], {}
        dem = demangle([b[1] for b in best.values()] + [r[0] for r in rejected.values()])
        for s in sorted(best):
            _, nm, body, rows = best[s]
            p, left = bytearray(body), []
            for r in rows:
                slots = [r["dest"]] if r["slot"] is None else self.t.slot.get(r["dest"], [])
                if r["class"] == "standin" or len(slots) != 1:
                    left.append({k: r[k] for k in KEYS})
                    continue
                struct.pack_into("<i", p, r["offset"], slots[0] + r["addend"] - s - r["offset"])
            p, tgt = bytes(p), self.t.rd(s, len(body))
            c = compare(p, tgt, left)
            assert c["relocation_qualified"], hex(s)
            if body not in at:
                at[body] = len(blob)
                blob += body
            recs.append({
                "id": pre + "%x" % s, "start": s, "end": s + len(body), "symbol": nm, "function": dem[nm],
                "body_offset": at[body], "length": len(body), "body_sha256": sha(body),
                "placed_offset": len(placed), "placed_sha256": sha(p), "target_sha256": sha(tgt),
                "compiled_raw_equal_bytes": compare(body, tgt, [{k: r[k] for k in KEYS} for r in rows])["raw_equal_bytes"],
                "raw_equal_bytes": c["raw_equal_bytes"], "unplaced": left,
                "fields": [dict(r, dest=hex(r["dest"]) if isinstance(r["dest"], int) else r["dest"],
                                slot=r["slot"] and hex(r["slot"])) for r in rows]})
            placed += p
        for s, (nm, bad) in sorted(rejected.items()):
            if s not in best:
                print("REJECT %#x %s: %s" % (s, dem[nm][:120], "; ".join(sorted(set(bad)))[:400]))
        print("accepted %d windows, %d bytes, %d distinct bodies; raw-equal bytes compiled %d, placed %d; unplaced fields %d" % (
            len(recs), sum(r["length"] for r in recs), len(at), sum(r["compiled_raw_equal_bytes"] for r in recs),
            sum(r["raw_equal_bytes"] for r in recs), sum(len(r["unplaced"]) for r in recs)))
        for r in recs:
            print("%#x %5d %s" % (r["start"], r["length"], r["function"][:200]))
        if write:
            (self.packet / "bodies.bin").write_bytes(blob)
            (self.packet / "placed.bin").write_bytes(placed)
            doc = {"schema_version": 1, "target_sha256": SHA, "captured_binary_executed": False,
                   "imports": {k: hex(v) for k, v in sorted(self.bind.items())}, "records": recs}
            (self.packet / "records.json").write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")

    def register(self):
        doc = json.loads((self.packet / "records.json").read_text())
        rel, ws = self.packet.relative_to(ROOT).as_posix(), []
        for i, r in enumerate(doc["records"]):
            w = {"id": r["id"], "label": "%s [layout-equivalent stand-in types]" % r["function"][:300],
                 "component": self.cfg["component"], "dependency": dependency(r["function"]), "target": "node115",
                 "start": r["start"], "end": r["end"], "target_body_sha256": r["target_sha256"],
                 "source": {"path": rel + "/placed.bin", "encoding": "binary", "offset": r["placed_offset"],
                            "length": r["length"], "body_sha256": r["placed_sha256"]},
                 "source_kind": "rustc 1.95.0 ThinLTO object of a layout stand-in harness; verified operands placed from the matched symbol map",
                 "boundary_basis": "Complete .eh_frame .text FDE and complete compiled STT_FUNC",
                 "evidence": rel + "/records.json",
                 "relocations": {"path": rel + "/records.json", "pointer": ["records", i, "unplaced"]} if r["unplaced"] else None}
            ws.append(w)
        shard = "research/byte-windows/%s.json" % self.cfg["shard"]
        (ROOT / shard).write_text(json.dumps({"schema_version": 1, "windows": ws}, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
        path = ROOT / "research/byte-windows.json"
        reg = json.loads(path.read_text())
        if shard not in reg["shards"]:
            reg["shards"].append(shard)
        for f in ("placed.bin", "records.json"):
            reg["evidence_sha256"][rel + "/" + f] = sha((self.packet / f).read_bytes())
        path.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
        print("registered", len(ws), "windows in", shard)


def demangle(names):
    names = sorted(set(names))
    out = subprocess.run(["rustfilt"], input="\n".join(names), capture_output=True, text=True, check=True).stdout
    return dict(zip(names, out.split("\n")))


def dependency(fn):
    if "drop_in_place" in fn:
        return "rust-core"
    m = re.match(r"<*(?:impl )?&?(?:mut )?(core|alloc|std)::", fn) or re.search(r" as (core|alloc|std)::", fn)
    return "rust-" + m.group(1)


if __name__ == "__main__":
    m = Matcher(sys.argv[1])
    if "--build" in sys.argv:
        m.build()
    if "--match" in sys.argv or "--write" in sys.argv:
        m.load()
        m.match("--write" in sys.argv)
    if "--register" in sys.argv:
        m.register()
