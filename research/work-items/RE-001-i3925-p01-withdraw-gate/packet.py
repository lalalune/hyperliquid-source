"""Compare named post-ThinLTO functions with complete #115 unwind ranges and resolve every masked field.

packet.py --write OBJDIR     select the windows of plan.json from fresh objects, write bodies.bin and census.json
packet.py --verify [OBJDIR]  recheck the saved packet against #115, and against fresh objects when given
packet.py --register         add the windows to the shard named in plan.json and pin the evidence
packet.py --packet DIR ...   work on another packet directory
packet.py --sizes OBJDIR RE  sizes of rebuilt functions, for the ones that do not match

A plan item with "near": true is a NEAR MISS: the rebuilt body has the #115 length and the same relocation
offsets, but some non-relocation bytes differ. Its window is registered offset-aligned with those differences
recorded (non_relocation_difference_offsets); it is not a match.

A plan item with "extent": N is an EXTENT MISMATCH: the rebuilt function has N bytes, not the #115 length. Both
complete extents are saved and registered with comparison_mode extent-mismatch: no aligned byte metric, no mask.

A Location relocation whose record names another file or line than #115 is reported as "location content differs":
both sides must be Location records, but the harness does not reproduce the original source paths and lines.

Masked fields are the four bytes of each ELF relocation. Their values are not predicted by a link: each one is
decoded from #115 and its destination is checked against what the object names (see `resolve`).
"""
import argparse, bisect, collections, glob, hashlib, json, os, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / "tools/byte_progress.py").is_file())
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC, GOT = (2, 4), (9, 41, 42)
sha = lambda b: hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        path = ROOT / "artifacts/node/115/hl-node"
        self.raw = path.read_bytes()
        if not (sha(self.raw) == SHA):
            raise AssertionError("wrong target")
        with path.open("rb") as f:
            elf = ELFFile(f)
            self.sec = dict((s.name, (s["sh_addr"], s["sh_offset"], s["sh_size"], s["sh_type"])) for s in elf.iter_sections())
            dyn = [s.name for s in elf.get_section_by_name(".dynsym").iter_symbols()]
        o, n = self.sec[".rela.dyn"][1:3]
        self.rel, self.ext = dict(), dict()
        for q in range(o, o + n, 24):
            a, i, d = struct.unpack_from("<QQq", self.raw, q)
            if i & 0xffffffff == 8:
                self.rel[a] = d
            elif i >> 32:
                self.ext[a] = dyn[i >> 32]
        h, eh, text = self.sec[".eh_frame_hdr"], self.sec[".eh_frame"], self.sec[".text"]
        b = self.raw[h[1]:h[1] + h[2]]
        self.fde = dict()
        for i in range(struct.unpack_from("<I", b, 8)[0]):
            a, f = struct.unpack_from("<ii", b, 12 + 8 * i)
            a += h[0]
            size = struct.unpack_from("<I", self.raw, f + h[0] - eh[0] + eh[1] + 12)[0]
            if text[0] <= a < text[0] + text[2]:
                self.fde[a] = a + size

    def read(self, a, n):
        for va, off, size, kind in self.sec.values():
            if va and va <= a < va + size and kind != 8:
                return self.raw[off + a - va:off + min(a - va + n, size)]
        return b""

    def section(self, a):
        return next((n for n, s in self.sec.items() if s[0] and s[0] <= a < s[0] + s[2]), None)


class Obj:
    def __init__(self, path):
        e = ELFFile(open(path, "rb"))
        self.sections = list(e.iter_sections())
        self.relocs = collections.defaultdict(dict)
        self.funcs, self.data = [], dict()
        st = e.get_section_by_name(".symtab")
        if not st:
            return
        syms = list(st.iter_symbols())
        for s in self.sections:
            if isinstance(s, RelocationSection):
                for r in s.iter_relocations():
                    self.relocs[s["sh_info"]][r["r_offset"]] = (r["r_info_type"], syms[r["r_info_sym"]], r["r_addend"])
        for s in syms:
            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"] and isinstance(s["st_shndx"], int):
                i, o, n = s["st_shndx"], s["st_value"], s["st_size"]
                rel = sorted(((x - o,) + tuple(r) for x, r in self.relocs[i].items() if o <= x < o + n), key=lambda r: r[0])
                self.funcs.append((s.name, self.bytes(i)[o:o + n], rel, i, o))

    def bytes(self, i):
        if i not in self.data:
            s = self.sections[i]
            self.data[i] = b"\0" * s["sh_size"] if s["sh_type"] == "SHT_NOBITS" else s.data()
        return self.data[i]


class Build:
    def __init__(self, objdir):
        # post-ThinLTO objects only: each has the thin-lto-after-pm bitcode beside it (dependency CGUs end in .rcgu.o.rcgu.o, the binary crate own CGUs in .rcgu.o)
        self.objs = [Obj(p) for p in sorted(glob.glob(str(objdir) + "/*.rcgu.o")) if os.path.exists(p[:-1] + "thin-lto-after-pm.bc")]
        self.by_name = collections.defaultdict(list)
        self.at = dict()
        for o in self.objs:
            for f in o.funcs:
                self.by_name[f[0]].append((o, f))
                self.at[(id(o), f[3], f[4])] = f


def masked(body, rel):
    b = bytearray(body)
    for r in rel:
        b[r[0]:r[0] + 4] = b"\0" * 4
    return bytes(b)


def same_function(t, fn, dest):
    """Is the target function at `dest` this rebuilt one, outside its relocation fields?"""
    size = len(fn[1])
    return t.fde.get(dest) == dest + size and masked(fn[1], fn[2]) == masked(t.read(dest, size), fn[2])


def same_data(t, obj, i, o, dest, size, depth=0):
    """Compare constant data at `dest`, following relocated pointers (vtables, &str tables) up to two levels."""
    want, have = bytearray(obj.bytes(i)[o:o + size]), bytearray(t.read(dest, size))
    if len(have) != size:
        return "size"
    for x, (k, s, a) in obj.relocs.get(i, dict()).items():
        if not o <= x < o + size:
            continue
        ptr = t.rel.get(dest + x - o)
        if ptr is None and t.ext.get(dest + x - o) is None:
            return "pointer %#x is not relocated" % (x - o)
        want[x - o:x - o + 8] = have[x - o:x - o + 8] = b"\0" * 8
        j = s["st_shndx"]
        if isinstance(j, int) and ptr is not None and not obj.sections[j]["sh_flags"] & 4 and depth < 2 \
                and s["st_info"]["type"] != "STT_SECTION" and s["st_size"] and not a:
            r = same_data(t, obj, j, s["st_value"], ptr, s["st_size"], depth + 1)
            if r:
                return r
    return None if want == have else "bytes " + bytes(want[:24]).hex() + " != " + bytes(have[:24]).hex()


def location(t, obj, i, o, dest):
    """core::panic::Location: the path prefix names the build host, so compare crate file, line and column."""
    r = obj.relocs.get(i, dict()).get(o)
    if not r or not isinstance(r[1]["st_shndx"], int) or t.rel.get(dest) is None:
        return None
    def row(head, text):
        n, line, col = struct.unpack("<QII", head)
        path = text(n) if n < 4096 else b""
        return (path.decode("latin1"), line, col) if path.endswith(b".rs") else None
    j, k = r[1]["st_shndx"], r[1]["st_value"] + r[2]
    here = row(obj.bytes(i)[o + 8:o + 24], lambda n: obj.bytes(j)[k:k + n])
    there = row(t.read(dest + 8, 16), lambda n: t.read(t.rel[dest], n))
    if not here or not there:
        return None
    short = lambda x: (re.sub(r"-\d[^/]*$", "", x[0].split("/src/")[-2].split("/")[-1]), x[0].split("/src/")[-1]) + x[1:]
    if short(here) == short(there):
        return "location %s:%d:%d" % there
    return "location content differs: target %s:%d:%d, harness %s:%d:%d" % (there + here)


def jump_table(t, obj, i, o, isec, ioff, dest, start, size):
    good = n = 0
    while True:
        r = obj.relocs.get(i, dict()).get(o + 4 * n)
        if not r or r[0] != 2 or r[1]["st_shndx"] != isec:
            break
        label = r[1]["st_value"] + r[2] - 4 * n - ioff
        if not 0 <= label < size:
            break
        good += struct.unpack("<i", t.read(dest + 4 * n, 4))[0] + dest - start == label
        n += 1
    return None if not n else ("" if good == n else "!") + "jump table %d/%d" % (good, n)


def resolve(t, build, obj, fn, start):
    """Rows (offset, type, addend, symbol, destination, verdict). A "!" in the verdict is a mismatch."""
    name, body, rel, isec, ioff = fn
    rows = []
    for off, kind, sym, addend in rel:
        dest = start + off + 4 + struct.unpack("<i", t.read(start + off, 4))[0]
        label, i, via = sym.name, sym["st_shndx"], ""
        if kind in GOT:
            slot, via = dest - 4 - addend, "got "
            dest = t.rel.get(slot)
            if dest is None:
                ext = t.ext.get(slot)
                rows.append((off, kind, addend, label, slot, "got " + ("" if ext == label else "!") + "external %s" % ext))
                continue
        code = isinstance(i, int) and obj.sections[i]["sh_flags"] & 4
        f = None
        if code:
            f = build.at.get((id(obj), i, sym["st_value"] + (0 if via else addend + 4)))
        elif not isinstance(i, int) and build.by_name.get(label):
            f = build.by_name[label][0][1]
        if f is not None:
            label = f[0]
            verdict = "function equal" if same_function(t, f, dest) else "!not a function" if dest not in t.fde else \
                "function differs (%d bytes here, %d in target)" % (len(f[1]), t.fde[dest] - dest)
        elif code or not isinstance(i, int):
            verdict = "function not in build" if dest in t.fde else "plt" if t.section(dest) != ".text" else "!not a function"
        else:
            s, o = obj.sections[i], sym["st_value"] + addend + 4
            size = sym["st_size"] if sym["st_info"]["type"] != "STT_SECTION" else 0
            label = label or s.name
            verdict = jump_table(t, obj, i, o, isec, ioff, dest, start, len(body)) or (size in (0, 24) and location(t, obj, i, o, dest)) or None
            if verdict is None:
                if not size:
                    data = obj.bytes(i)
                    size = data.index(b"\0", o) - o if s["sh_flags"] & 0x20 else \
                        s["sh_entsize"] - o % s["sh_entsize"] if s["sh_flags"] & 0x10 else len(data) - o
                bad = same_data(t, obj, i, o, dest, size)
                verdict = "!data " + bad if bad else "data equal (%d bytes)" % size
        rows.append((off, kind, addend, label, dest, via + verdict))
    return rows


def pick(t, build, item):
    """The best rebuilt function for one planned window: equal outside relocation fields, fewest open references."""
    a, best = int(item["start"], 16), None
    if item.get("extent"):
        found = sorted((fn[0], fn[1]) for obj in build.objs for fn in obj.funcs
                       if re.search(item["symbol"], fn[0]) and len(fn[1]) == item["extent"])
        if not (len(set(b for _, b in found)) <= 1):
            raise AssertionError(("several bodies of the planned extent", hex(a)))
        return a, found and ((0, 0), (found[0][0], found[0][1]), [])
    for obj in build.objs:
        for fn in obj.funcs:
            if not re.search(item["symbol"], fn[0]):
                continue
            if not same_function(t, fn, a) and not (item.get("near") and t.fde.get(a) == a + len(fn[1])):
                continue
            rows = resolve(t, build, obj, fn, a)
            score = (sum("!" in r[5] for r in rows), sum("differs" in r[5] or "not in build" in r[5] for r in rows))
            if best is None or score < best[0]:
                best = (score, fn, rows)
    return a, best


def strip(name):
    return re.sub(r"17h[0-9a-f]{16}E.*$|\.llvm\.\d+$", "", re.sub(r"anon\.[0-9a-f]+", "anon", name))


def write(pkt, objdir):
    t, build, plan = Target(), Build(objdir), json.loads((pkt / "plan.json").read_text())
    pool, windows, where, ok = bytearray(), [], dict(), True
    for item in plan["windows"]:
        a, best = pick(t, build, item)
        if best is None or best[0][0]:
            print("FAIL", hex(a), "no body" if best is None else [r for r in best[2] if "!" in r[5]][:4])
            ok = False
            continue
        _, fn, rows = best
        body = fn[1]
        if body not in where:
            where[body] = len(pool)
            pool += body
        if item.get("extent"):
            end = t.fde[a]
            if not (end - a != len(body)):
                raise AssertionError()
            windows.append(dict(start=a, end=end, component=item["component"], dependency=item.get("dependency"),
                                label=item["label"], symbol=strip(fn[0]), offset=where[body], source_length=len(body),
                                body_sha256=sha(body), target_body_sha256=sha(t.read(a, end - a)), extent=True,
                                raw_equal_bytes=0, near=False))
            print(hex(a), end - a, "extent mismatch: rebuild", len(body))
            continue
        target = t.read(a, len(body))
        rel = [dict(offset=r[0], type=r[1], addend=r[2]) for r in rows]
        result = byte_progress.compare(body, target, rel)
        if not (result["relocation_qualified"] or item.get("near")):
            raise AssertionError()
        one = collections.defaultdict(set)
        for r in rows:
            if "function" in r[5]:
                one[strip(r[3])].add(r[4])
        split = sorted(k for k, v in one.items() if k and len(v) > 1)
        windows.append(dict(start=a, end=a + len(body), component=item["component"], dependency=item.get("dependency"),
                            label=item["label"], symbol=strip(fn[0]), offset=where[body], body_sha256=sha(body),
                            target_body_sha256=sha(target), raw_equal_bytes=result["raw_equal_bytes"], split_symbols=split,
                            near=bool(item.get("near")), non_relocation_difference_offsets=result["non_relocation_difference_offsets"],
                            references=[dict(offset=r[0], symbol=strip(r[3]), destination=r[4], verdict=r[5]) for r in rows],
                            relocations=rel))
        kinds = collections.Counter(re.sub(r"\d+", "N", r[5].split(" (")[0]) for r in rows)
        print(hex(a), len(body), "raw", result["raw_equal_bytes"], "split", len(split), dict(kinds))
        for r in rows:
            if "differs" in r[5] or "not in build" in r[5]:
                print("   ", hex(r[0]), strip(r[3])[:110], hex(r[4]), r[5])
    if not (ok):
        raise AssertionError("packet incomplete")
    (pkt / "bodies.bin").write_bytes(pool)
    doc = dict(target_sha256=SHA, windows_total=len(windows), bytes_total=sum(w["end"] - w["start"] for w in windows),
               raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows), windows=windows)
    (pkt / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    print("windows", doc["windows_total"], "bytes", doc["bytes_total"], "raw-equal", doc["raw_equal_bytes"])


def verify(pkt, objdir=None):
    t, doc = Target(), json.loads((pkt / "census.json").read_text())
    pool, plan = (pkt / "bodies.bin").read_bytes(), json.loads((pkt / "plan.json").read_text())
    if not ([w["start"] for w in doc["windows"]] == [int(i["start"], 16) for i in plan["windows"]]):
        raise AssertionError()
    raw = controls = 0
    for w in doc["windows"]:
        size = w["end"] - w["start"]
        if not (t.fde[w["start"]] == w["end"]):
            raise AssertionError("not a complete unwind range")
        if w.get("extent"):
            body = pool[w["offset"]:w["offset"] + w["source_length"]]
            if not (sha(body) == w["body_sha256"] and sha(t.read(w["start"], size)) == w["target_body_sha256"]):
                raise AssertionError()
            if not (len(body) != size):
                raise AssertionError()
            print("extent mismatch", hex(w["start"]), "target", size, "rebuild", len(body))
            continue
        body, target = pool[w["offset"]:w["offset"] + size], t.read(w["start"], size)
        if not (sha(body) == w["body_sha256"] and sha(target) == w["target_body_sha256"]):
            raise AssertionError()
        result = byte_progress.compare(body, target, w["relocations"])
        if not (result["raw_equal_bytes"] == w["raw_equal_bytes"]):
            raise AssertionError()
        if not (result["non_relocation_difference_offsets"] == w["non_relocation_difference_offsets"]):
            raise AssertionError()
        if not (result["relocation_qualified"] or w["near"]):
            raise AssertionError()
        raw += w["raw_equal_bytes"]
        rel = [(r["offset"],) for r in w["relocations"]]
        for r, ref in zip(w["relocations"], w["references"]):
            d = w["start"] + r["offset"] + 4 + struct.unpack("<i", target[r["offset"]:r["offset"] + 4])[0]
            if ref["verdict"].startswith("got "):
                d -= 4 + r["addend"]
                d = t.rel.get(d, d)
            if not (d == ref["destination"] and "!" not in ref["verdict"]):
                raise AssertionError((hex(w["start"]), r))
        fields, want = set(o + k for o, in rel for k in range(4)), masked(body, rel)
        for i in range(size):
            if i not in fields:
                bad = bytearray(target)
                bad[i] ^= 1
                if not (masked(bad, rel) != want):
                    raise AssertionError()
                controls += 1
    if not (raw == doc["raw_equal_bytes"]):
        raise AssertionError()
    near = [w for w in doc["windows"] if w["near"]]
    if near:
        print("near misses", len(near), "windows,", sum(len(w["non_relocation_difference_offsets"]) for w in near), "non-relocation bytes differ")
    print("verified", doc["windows_total"], "windows", doc["bytes_total"], "bytes", raw, "raw-equal;", controls, "one-bit changes rejected")
    if objdir:
        build = Build(objdir)
        for item, w in zip(plan["windows"], doc["windows"]):
            a, best = pick(t, build, item)
            if not (best and not best[0][0] and sha(best[1][1]) == w["body_sha256"]):
                raise AssertionError(("rebuild differs", hex(a)))
        print("rebuild gives the same", len(doc["windows"]), "bodies")


def register(pkt):
    plan, doc = json.loads((pkt / "plan.json").read_text()), json.loads((pkt / "census.json").read_text())
    rel, shard = pkt.relative_to(ROOT).as_posix(), ROOT / plan["shard"]
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_text())
    dump = lambda p, v: p.write_text(json.dumps(v, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    cur = json.loads(shard.read_text()) if shard.is_file() else dict(schema_version=1, windows=[])
    cur["windows"] = [w for w in cur["windows"] if w["evidence"] != rel + "/census.json"]
    taken = sorted((w["start"], w["end"]) for w in byte_progress.load_registry(ROOT)["windows"] if w["evidence"] != rel + "/census.json")
    starts = [a for a, _ in taken]
    for i, w in enumerate(doc["windows"]):
        k = bisect.bisect_left(starts, w["end"])
        if not (not any(e > w["start"] for _, e in taken[max(0, k - 2):k])):
            raise AssertionError(("already registered", hex(w["start"])))
        row = dict(id="%s%x" % (plan["prefix"], w["start"]), label="%s (%#x)" % (w["label"], w["start"]), component=w["component"])
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        if w.get("extent"):
            row.update(target="node115", start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                       source=dict(path=rel + "/bodies.bin", encoding="binary", offset=w["offset"], length=w["source_length"],
                                   body_sha256=w["body_sha256"]),
                       source_kind="published-crate rebuild" if w["dependency"] else "first-party clean-room rebuild",
                       boundary_basis="Complete #115 .eh_frame FDE; rebuilt post-ThinLTO STT_FUNC of %d bytes (extent mismatch)" % w["source_length"],
                       evidence=rel + "/census.json", comparison_mode="extent-mismatch")
            cur["windows"].append(row)
            continue
        row.update(target="node115", start=w["start"], end=w["end"], target_body_sha256=w["target_body_sha256"],
                   source=dict(path=rel + "/bodies.bin", encoding="binary", offset=w["offset"], length=w["end"] - w["start"],
                               body_sha256=w["body_sha256"]),
                   source_kind="published-crate rebuild" if w["dependency"] else "first-party clean-room rebuild",
                   boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length" +
                   ("; near miss, %d non-relocation bytes differ" % len(w["non_relocation_difference_offsets"]) if w["near"] else ""),
                   evidence=rel + "/census.json", relocations=dict(path=rel + "/census.json", pointer=["windows", i, "relocations"]))
        cur["windows"].append(row)
    cur["windows"].sort(key=lambda w: w["start"])
    dump(shard, cur)
    if plan["shard"] not in index["shards"]:
        index["shards"] = sorted(index["shards"] + [plan["shard"]])
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][rel + "/" + name] = sha((pkt / name).read_bytes())
    dump(index_path, index)
    print("registered", len(doc["windows"]), "windows in", plan["shard"])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--packet", type=Path, default=HERE)
    ap.add_argument("--write", metavar="OBJDIR")
    ap.add_argument("--verify", nargs="?", const="", metavar="OBJDIR")
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--sizes", nargs=2, metavar=("OBJDIR", "REGEX"), help="sizes of the rebuilt functions with a matching symbol")
    args = ap.parse_args()
    if args.sizes:
        found = set((len(f[1]), strip(f[0])) for o in Build(args.sizes[0]).objs for f in o.funcs if re.search(args.sizes[1], f[0]))
        print(*("%d %s" % x for x in sorted(found)), sep="\n")
    pkt = args.packet.resolve()
    if args.write:
        write(pkt, args.write)
    if args.verify is not None:
        verify(pkt, args.verify or None)
    if args.register:
        register(pkt)
