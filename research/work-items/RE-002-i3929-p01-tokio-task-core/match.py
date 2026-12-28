#!/usr/bin/env python3
"""Match compiler sections against node #115 FDEs and follow every relocation in the target.

match.py --generate <target/release/deps> [--packet DIR]   write bodies.bin and census.json
match.py [--packet DIR]                                    verify the committed packet

The body must equal the complete FDE outside its relocation fields. Each field is then
decoded from the target. Compiler-private data must have the same bytes at the decoded
address (pointers inside it are followed too); a difference rejects the window.
Callees are reported, not required: see the status names in census.json.
"""
import argparse
import bisect
import collections
import glob
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import RELAXATIONS, TLS_RELAXATIONS, compare, relaxation_bytes  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT = (9, 41, 42)
PCREL = (2, 4, 9, 41, 42)
BAD = ("data-differs", "import-differs", "not-a-function-start", "unresolved-got")
DISASM = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Target:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        assert sha(self.data) == TARGET_SHA256
        self.secs = [s for s in sections(self.data) if s["address"]]
        named = dict((s["name"], s) for s in self.secs)
        self.text = named[".text"]
        rows = [(f["start"], f["end"]) for f in fde_extents(self.data)[1] if f["section"] == ".text"]
        self.fdes = dict(sorted(rows))
        self.relative, self.symbolic = dict(), dict()
        dynsym, dynstr, rela = named[".dynsym"], named[".dynstr"], named[".rela.dyn"]
        for pos in range(rela["offset"], rela["offset"] + rela["size"], 24):
            off, info, add = struct.unpack_from("<QQq", self.data, pos)
            if info & 0xffffffff == 8:
                self.relative[off] = add
            elif info >> 32:
                at = struct.unpack_from("<I", self.data, dynsym["offset"] + 24 * (info >> 32))[0] + dynstr["offset"]
                self.symbolic[off] = self.data[at:self.data.index(0, at)].decode()

    def read(self, va, size):
        for s in self.secs:
            if s["address"] <= va and va + size <= s["address"] + s["size"] and s["name"] not in (".bss", ".tbss"):
                at = s["offset"] + va - s["address"]
                return self.data[at:at + size]
        return None


class Object:
    def __init__(self, path):
        o = self.o = Path(path).read_bytes()
        self.name = Path(path).name
        shoff = struct.unpack_from("<Q", o, 40)[0]
        num, strndx = struct.unpack_from("<HH", o, 60)
        head = struct.unpack_from("<IIQQQQIIQQ", o, shoff)
        num = num or head[5]
        strndx = head[6] if strndx == 0xffff else strndx
        self.secs = [struct.unpack_from("<IIQQQQIIQQ", o, shoff + 64 * i) for i in range(num)]
        names = self.secs[strndx][4]
        self.secname = [self.cstr(names + s[0]) for s in self.secs]
        sym = next(s for s in self.secs if s[1] == 2)
        ext = next((s for s in self.secs if s[1] == 18), None)
        strs = self.secs[sym[6]][4]
        self.syms, self.funcs = [], collections.defaultdict(list)
        for i in range(sym[5] // 24):
            n, info, _, shn, val, size = struct.unpack_from("<IBBHQQ", o, sym[4] + 24 * i)
            if shn == 0xffff and ext:
                shn = struct.unpack_from("<I", o, ext[4] + 4 * i)[0]
            name = self.cstr(strs + n) if n else ""
            self.syms.append((name, shn, val, size, info & 15))
            if info & 15 == 2 and size and val == 0 and shn < num and size == self.secs[shn][5]:
                self.funcs[shn].append(name)
        self.rela = dict((s[7], s) for s in self.secs if s[1] == 4)
        self.cache = dict()

    def cstr(self, at):
        return self.o[at:self.o.index(0, at)].decode("utf-8", "replace")

    def body(self, i):
        s = self.secs[i]
        return self.o[s[4]:s[4] + s[5]]

    def rels(self, i):
        if i not in self.cache:
            s = self.rela.get(i)
            rows = [struct.unpack_from("<QQq", self.o, p) for p in range(s[4], s[4] + s[5], 24)] if s else []
            self.cache[i] = sorted((off, info & 0xffffffff, add, info >> 32) for off, info, add in rows)
        return self.cache[i]


def blank(body, rels):
    out = bytearray(body)
    for off, kind, _, _ in rels:
        lo, hi = off, off + (8 if kind in (1, 24) else 4)
        if kind in (19, 22, 41, 42):
            lo = max(0, off - 4)
        if kind == 19:
            hi = off + 12
        hi = min(hi, len(out))
        out[lo:hi] = bytes(hi - lo)
    return bytes(out)


def describe(body, target, rels):
    """Relocation rows for byte_progress.compare, with any link-time relaxation named."""
    rows = []
    for off, kind, add, _ in rels:
        row = dict(offset=off, width=4, kind=kind, addend=add)
        for n in TLS_RELAXATIONS if kind in (19, 22) else RELAXATIONS if kind in (41, 42) else ():
            if relaxation_bytes(body, target, off, kind, n) is not None:
                row["relaxation"] = n
                break
        rows.append(row)
    return rows


class Follow:
    def __init__(self, target, objects):
        self.t = target
        self.defs, self.vars, self.paths = dict(), dict(), set()
        for o in objects:
            for i, names in o.funcs.items():
                for n in names:
                    self.defs.setdefault(n, (o, i))
            for name, shn, val, size, typ in o.syms:
                if name and size and typ == 1 and 0 < shn < len(o.secs):
                    self.vars.setdefault(name, (o, shn, val, size))

    def callee(self, name, o, sec, dest):
        if dest not in self.t.fdes:
            return "not-a-function-start"
        o, sec = (o, sec) if sec else self.defs.get(name, (None, 0))
        if not sec:
            return "callee-not-in-build"
        b, size = o.body(sec), self.t.fdes[dest] - dest
        rels = o.rels(sec)
        same = len(b) == size and blank(b, rels) == blank(self.t.read(dest, size), rels)
        return "callee-equal" if same else "callee-differs"

    def content(self, o, sec, start, size, dest, depth):
        if o.secs[sec][1] == 8:
            return "zero-data"
        want, have = o.body(sec)[start:start + size], self.t.read(dest, size)
        if have is None or len(want) != size:
            return "data-differs"
        local = [(r[0] - start, *r[1:]) for r in o.rels(sec) if start <= r[0] < start + size]
        if size == 24 and len(local) == 1 and local[0][:2] == (0, 1):
            found = self.location(o, want, have, local[0], dest)
            if found:
                return found
        paths = self.path_fields(o, want, have, local, dest)
        want, have = bytearray(want), bytearray(have)
        for off in paths:
            want[off + 8:off + 16] = have[off + 8:off + 16] = bytes(8)
        if blank(want, local) != blank(have, local):
            return "data-differs"
        bases = set()
        for off, kind, add, sym in local:
            if kind != 2:
                continue
            name, shn, val, ssize, _ = o.syms[sym]
            if not 0 < shn < len(o.secs) or not o.secs[shn][2] & 4:
                return "data-differs"
            got = dest + struct.unpack_from("<i", have, off)[0]
            bases.add(got - (val + add - off))
        if len(bases) > 1 or (bases and next(iter(bases)) not in self.t.fdes):
            return "data-differs"
        local = [r for r in local if r[1] != 2]
        for off, kind, add, sym in local:
            if off in paths:
                continue
            ptr = self.t.relative.get(dest + off)
            if kind != 1 or (ptr is None and dest + off not in self.t.symbolic):
                return "data-differs"
            name, shn, val, ssize, _ = o.syms[sym]
            if ptr is None or not 0 < shn < len(o.secs):
                continue
            if o.secs[shn][2] & 4:
                if ptr not in self.t.fdes:
                    return "data-differs"
            elif depth < 3 and self.pointee(o, shn, val, ssize, add, ptr, depth + 1) == "data-differs":
                return "data-differs"
        return "data-equal"

    def path_fields(self, o, want, have, local, dest):
        """(pointer, length) pairs naming the same source file below the crate directory."""
        same = set()
        for off, kind, add, sym in local:
            if kind != 1 or off + 16 > len(want):
                continue
            name, shn, val, _, _ = o.syms[sym]
            ptr = self.t.relative.get(dest + off)
            n, m = struct.unpack_from("<Q", want, off + 8)[0], struct.unpack_from("<Q", have, off + 8)[0]
            if ptr is None or not 0 < shn < len(o.secs) or not 4 < n < 400 or not 4 < m < 400:
                continue
            ours, theirs = o.body(shn)[val + add:][:n], self.t.read(ptr, m)
            if theirs and b".rs" in ours and b".rs" in theirs and self.same_path(ours, theirs):
                same.add(off)
        return same

    def same_path(self, ours, theirs):
        """Equal after reducing registry, z_vendor, z_forks and relative fork paths to <crate>/src/."""
        self.paths.add(theirs.decode("latin-1"))
        return crate_path(ours) == crate_path(theirs)

    def location(self, o, want, have, rel, dest):
        """core::panic::Location: same line, column and path below the crate directory."""
        (n, line, col), (m, line2, col2) = struct.unpack("<QII", want[8:]), struct.unpack("<QII", have[8:])
        name, shn, val, ssize, _ = o.syms[rel[3]]
        ptr = self.t.relative.get(dest)
        if not 0 < shn < len(o.secs) or ptr is None or not 4 < n < 400 or not 4 < m < 400:
            return None
        ours, theirs = o.body(shn)[val + rel[2]:][:n], self.t.read(ptr, m)
        if not ours.endswith(b".rs") or theirs is None:
            return None
        self.paths.add(theirs.decode("latin-1"))
        same = crate_path(ours) == crate_path(theirs)
        if same and (line, col) == (line2, col2):
            return "location-equal" if ours == theirs else "location-equal-below-crate"
        return "data-differs"

    def pointee(self, o, shn, val, ssize, add, ptr, depth):
        """Compare the rest of the addressed symbol, merged constant or terminated string."""
        at, flags, entry = val + add, o.secs[shn][2], o.secs[shn][9]
        if ssize:
            size = ssize - add
        elif flags & 0x20:
            size = o.body(shn).find(0, at) + 1 - at
        else:
            size = entry if flags & 0x10 else o.secs[shn][5] - at
        if size <= 0:
            return "empty-data"
        return self.content(o, shn, at, size, ptr, depth)

    def field(self, o, body, start, rel, stops):
        off, kind, add, sym = rel
        name, shn, val, ssize, _ = o.syms[sym]
        if kind not in PCREL:
            return name, None, "tls"
        tail = stops[bisect.bisect_right(stops, off)] - off
        dest = start + off + struct.unpack("<i", self.t.read(start + off, 4))[0] - add
        relaxed = kind in (41, 42) and self.t.read(start + off - 2, 2) != body[off - 2:off]
        if kind in GOT and not relaxed:
            if dest in self.t.symbolic:
                ext = self.t.symbolic[dest]
                return name, None, "import-equal" if ext == name else "import-differs:" + ext
            dest = self.t.relative.get(dest)
            if dest is None:
                return name, None, "unresolved-got"
            add = -tail
        text = self.t.text
        if not 0 < shn < len(o.secs):
            inside = text["address"] <= dest < text["address"] + text["size"]
            if inside:
                return name, dest, self.callee(name, o, 0, dest)
            if name not in self.vars:
                return name, dest, "data-not-in-build"
            o, shn, val, ssize = self.vars[name]
            return name, dest, self.pointee(o, shn, val, ssize, add + tail, dest + add + tail, 0)
        label = name or o.secname[shn]
        if o.secs[shn][2] & 4:
            return label, dest, self.callee(name, o, shn, dest)
        return label, dest, self.pointee(o, shn, val, ssize, add + tail, dest + add + tail, 0)


CRATE_DIR = re.compile(rb"(?:[^ ]*/registry/src/[^/]+/|(?:[^ ]*/)?z_vendor/|(?:[^ ]*/)?z_forks/|(?:[^ ]*/)?vendor/|(?<![^ ]))([a-z0-9_-]+?)(?:-[0-9][^/]*|-fork)?/src/")


def crate_path(path):
    return CRATE_DIR.sub(rb"\1/src/", path)


def occupied(prefix):
    rows = []
    for p in [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]:
        rows += [(w["start"], w["end"]) for w in json.loads(p.read_text(encoding="utf-8")).get("windows", [])
                 if w.get("target") == "node115" and not w["id"].startswith(prefix)]
    return sorted(rows)


def first_crate(symbol):
    """First crate named in a mangled symbol, skipping core, alloc and std."""
    head = re.match(r"_ZN(\d+)", symbol)
    if head:
        name = symbol[head.end():head.end() + int(head.group(1))]
        if re.fullmatch(r"[a-z_][a-z0-9_]*", name) and name not in ("core", "alloc", "std"):
            return name
    found = [n for n in re.findall(r"(?<![A-Za-z0-9_.])([a-z_][a-z0-9_]*)[.][.]", symbol) if n not in ("core", "alloc", "std")]
    return found[0] if found else None


def owner(conf, symbol):
    crate = first_crate(symbol)
    return next((r for r in conf["owners"] if r.get("first_crate", crate) == crate and re.search(r["symbol"], symbol)), None)


def located(rule, paths):
    """Owner rules may require a Location under one source tree and forbid another."""
    if any(f in p for f in rule.get("forbid_locations", ()) for p in paths):
        return False
    need = rule.get("require_locations")
    return not need or any(n in p for n in need for p in paths)


def candidates(conf, t):
    busy = occupied(conf["window_prefix"])
    starts = [a for a, _ in busy]
    only, skip = set(conf.get("only", [])), conf.get("skip", dict())
    sizes = collections.defaultdict(list)
    for a, b in t.fdes.items():
        i = bisect.bisect_right(starts, a)
        free = not (i and busy[i - 1][1] > a) and not (i < len(busy) and busy[i][0] < b)
        if free and b - a >= conf.get("min_bytes", 24) and hex(a) not in skip and (not only or hex(a) in only):
            sizes[b - a].append(a)
    return sizes


def generate(deps, here):
    conf = json.loads((here / "packet.json").read_text(encoding="utf-8"))
    t = Target()
    sizes = candidates(conf, t)
    best, refused = dict(), dict()
    for d in deps:
        paths = sorted(glob.glob(str(d) + "/*.rcgu.o"))
        objects = [Object(p) for p in paths if open(p, "rb").read(4) == b"\x7fELF"]
        for o in objects:
            o.build = Path(d).name
        scan(conf, t, sizes, objects, Follow(t, objects), best, refused)
    write(here, conf, t, best, refused)


def scan(conf, t, sizes, objects, follow, best, refused):
    for o in objects:
        for sec, names in o.funcs.items():
            b = o.body(sec)
            if len(b) not in sizes:
                continue
            rels, name = o.rels(sec), sorted(names)[0]
            rule = owner(conf, name)
            if rule is None or any(k not in (*PCREL, 19, 22, 23) for _, k, _, _ in rels):
                continue
            if len(b) - 4 * len(rels) < conf.get("min_unmasked", 20):
                continue
            mb = blank(b, rels)
            for a in sizes[len(b)]:
                tgt = t.read(a, len(b))
                if mb != blank(tgt, rels):
                    continue
                rows = describe(b, tgt, rels)
                try:
                    res = compare(b, tgt, rows)
                except ValueError:
                    continue
                if not res["relocation_qualified"] or not local_exec_consistent(tgt, rels):
                    continue
                stops = [i.address + i.size for i in DISASM.disasm(b, 0)]
                follow.paths = set()
                refs = [follow.field(o, b, a, r, stops) for r in rels]
                if not located(rule, follow.paths):
                    continue
                count = collections.Counter(r[2].split(":")[0] for r in refs)
                rank = (sum(count[k] for k in BAD), count["callee-differs"], count["callee-not-in-build"])
                if rank[0]:
                    if a not in refused or rank < refused[a][0]:
                        refused[a] = (rank, name, [r for r in refs if r[2].split(":")[0] in BAD][:3])
                elif a not in best or rank < best[a][0]:
                    best[a] = (rank, name, rule, b, rows, refs, res, o.build + "/" + o.name, count)


def local_exec_consistent(target, rels):
    """R_X86_64_TPOFF32 fields naming one symbol and addend must hold one thread-pointer offset in the target."""
    seen = dict()
    for off, kind, add, sym in rels:
        if kind == 23 and seen.setdefault((sym, add), target[off:off + 4]) != target[off:off + 4]:
            return False
    return True


def listing(refs):
    return [[n, d and hex(d), s] for n, d, s in refs]


def write(here, conf, t, best, refused):
    bodies, index, records = bytearray(), dict(), []
    total = collections.Counter()
    for a, (_, name, rule, b, rows, refs, res, obj, count) in sorted(best.items()):
        if b not in index:
            index[b] = len(bodies)
            bodies += b
        total += count
        records.append(dict(
            id=conf["window_prefix"] + format(a, "x"), start=a, end=a + len(b), bytes=len(b), crate=rule["crate"],
            dependency=rule["dependency"], license=rule["license"], source_symbol=name.split(".llvm.")[0], object=obj,
            raw_equal=res["raw_equal"], raw_equal_bytes=res["raw_equal_bytes"],
            target_body_sha256=sha(t.read(a, len(b))), source_body_sha256=sha(b), source_offset=index[b],
            reference_status=dict(sorted(count.items())), relocations=rows, references=listing(refs)))
    (here / "bodies.bin").write_bytes(bodies)
    doc = dict(
        schema_version=1, target=TARGET, target_sha256=TARGET_SHA256, window_count=len(records),
        total_bytes=sum(r["bytes"] for r in records), raw_equal_bytes=sum(r["raw_equal_bytes"] for r in records),
        raw_equal_windows=sum(r["raw_equal"] for r in records), unique_bodies=len(index),
        bodies_sha256=sha(bytes(bodies)), reference_status=dict(sorted(total.items())),
        refused=[dict(start=hex(a), symbol=n, examples=listing(r)) for a, (_, n, r) in sorted(refused.items())
                 if a not in best],
        records=records)
    (here / "census.json").write_text(json.dumps(doc, indent=None, separators=(",", ":")) + "\n", encoding="utf-8")
    report(doc)


def report(doc):
    for r in doc["records"]:
        print(hex(r["start"]), r["bytes"], r["raw_equal_bytes"], r["crate"], r["source_symbol"][:110],
              json.dumps(r["reference_status"]))
    for r in doc["refused"]:
        print("refused", r["start"], r["symbol"][:90], r["examples"][0])
    print("%d windows, %d bytes, %d raw-equal bytes, %d raw-equal windows, %d distinct bodies, references %s" % (
        doc["window_count"], doc["total_bytes"], doc["raw_equal_bytes"], doc["raw_equal_windows"],
        doc["unique_bodies"], json.dumps(doc["reference_status"])))


def verify(here, target=None):
    conf = json.loads((here / "packet.json").read_text(encoding="utf-8"))
    doc = json.loads((here / "census.json").read_text(encoding="utf-8"))
    bodies = (here / "bodies.bin").read_bytes()
    t = target or Target()
    assert sha(bodies) == doc["bodies_sha256"] and doc["target_sha256"] == TARGET_SHA256
    busy = occupied(conf["window_prefix"])
    last = total = raw = 0
    for r in doc["records"]:
        a, b = r["start"], r["end"]
        assert a >= last and t.fdes[a] == b, hex(a)
        last = b
        i = bisect.bisect_left(busy, (b, 0))
        assert not i or busy[i - 1][1] <= a, "overlap at " + hex(a)
        src, tgt = bodies[r["source_offset"]:][:b - a], t.read(a, b - a)
        assert sha(src) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], hex(a)
        res = compare(src, tgt, r["relocations"])
        assert res["relocation_qualified"] and res["raw_equal_bytes"] == r["raw_equal_bytes"], hex(a)
        assert owner(conf, r["source_symbol"])["crate"] == r["crate"]
        assert not any(r["reference_status"].get(k) for k in BAD)
        tpoff = dict()
        for row, (name, _, _) in zip(r["relocations"], r["references"], strict=True):
            if row["kind"] == 23:
                field = tgt[row["offset"]:row["offset"] + 4]
                assert tpoff.setdefault((name, row["addend"]), field) == field, (hex(a), row)
        for row, (_, dest, _) in zip(r["relocations"], r["references"], strict=True):
            if dest is None or row["kind"] not in PCREL:
                continue
            at = a + row["offset"]
            got = at + struct.unpack("<i", t.read(at, 4))[0] - row["addend"]
            if row["kind"] in GOT and "relaxation" not in row:
                got = t.relative[got]
            assert got == int(dest, 16), (hex(a), row)
        total, raw = total + b - a, raw + res["raw_equal_bytes"]
    assert (total, raw, len(doc["records"])) == (doc["total_bytes"], doc["raw_equal_bytes"], doc["window_count"])
    return doc


def note(conf, r):
    text = conf.get("notes", dict()).get(hex(r["start"]))
    return " [" + text + "]" if text else ""


def build_delta(conf, rel, records, bodies_sha, census_sha):
    windows = []
    for i, r in enumerate(records):
        w = dict(
            id=r["id"], label=r["crate"] + " " + r["source_symbol"][:120] + note(conf, r), component=conf["component"],
            dependency=r["dependency"], target="node115", start=r["start"], end=r["end"],
            target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild" if r["dependency"] else "first-party clean-room rebuild",
            boundary_basis="Complete .eh_frame FDE equal to one rustc 1.95.0 ThinLTO section outside relocation "
                           "fields; compiler-private data compared at the decoded addresses",
            evidence=rel + "/census.json")
        if r["relocations"]:
            w["relocations"] = dict(path=rel + "/census.json", pointer=["records", i, "relocations"])
        windows.append(w)
    pins = dict([(rel + "/census.json", census_sha), (rel + "/bodies.bin", bodies_sha)])
    return dict(evidence_sha256=pins, windows=windows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path, nargs="+")
    ap.add_argument("--packet", type=Path, default=HERE)
    args = ap.parse_args()
    if args.generate:
        generate(args.generate, args.packet.resolve())
    else:
        report(verify(args.packet.resolve()))


if __name__ == "__main__":
    main()
