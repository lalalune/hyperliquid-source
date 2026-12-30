"""Build the harness, compare each function with node #115 and check what every operand points to.

  build.py            verify the committed bodies.bin / windows.json against the target (no compiler needed)
  build.py --rebuild  also compile harness/ twice with rustc 1.95.0 and require the committed bytes
  build.py --write    rebuild and rewrite bodies.bin and windows.json
  build.py --negative compile the negative controls listed in packet.json
"""
import hashlib, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections

CFG = json.loads((HERE / "packet.json").read_text(encoding="utf-8"))
TARGET = ROOT / "artifacts/node/115/hl-node"


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Target:
    def __init__(self):
        self.blob = TARGET.read_bytes()
        assert sha(self.blob) == CFG["target_sha256"], "wrong target"
        self.secs = [s for s in sections(self.blob) if s["address"] and s["name"] not in (".bss", ".tbss")]
        self.rel = {}
        s = next(s for s in self.secs if s["name"] == ".rela.dyn")
        for o, info, add in struct.iter_unpack("<QQq", self.blob[s["offset"]:s["offset"] + s["size"]]):
            self.rel[o] = add if info & 0xffffffff == 8 else ("sym", info >> 32)

    def fde_end(self, start):
        """End of the unwind entry that starts at start, from .eh_frame_hdr."""
        h = next(s for s in self.secs if s["name"] == ".eh_frame_hdr")
        assert self.at(h["address"], 4) == b"\x01\x1b\x03\x3b"
        n, = struct.unpack("<I", self.at(h["address"] + 8, 4))
        for pc, f in struct.iter_unpack("<ii", self.at(h["address"] + 12, 8 * n)):
            if h["address"] + pc == start:
                fde = h["address"] + f
                first, size = struct.unpack("<iI", self.at(fde + 8, 8))
                assert fde + 8 + first == start
                return start + size
        raise AssertionError(f"no unwind entry at {start:#x}")

    def at(self, va, n):
        for s in self.secs:
            if s["address"] <= va < s["address"] + s["size"]:
                return self.blob[s["offset"] + va - s["address"]:][:n]
        raise AssertionError(f"unmapped {va:#x}")


class Obj:
    """Relocatable x86-64 ELF: function bodies with their real relocation records."""
    def __init__(self, path):
        b = self.b = Path(path).read_bytes()
        shoff, = struct.unpack_from("<Q", b, 40)
        n, stri = struct.unpack_from("<HH", b, 60)
        H = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + 64 * i) for i in range(n)]

        def name(t, o):
            return b[t + o:b.index(b"\0", t + o)].decode()
        self.H, self.names = H, [name(H[stri][4], h[0]) for h in H]
        st = next(h for h in H if h[1] == 2)
        self.syms = []
        for o in range(st[4], st[4] + st[5], 24):
            nm, info, _, shn, val, sz = struct.unpack_from("<IBBHQQ", b, o)
            self.syms.append((name(H[st[6]][4], nm), info, shn, val, sz))
        self.rel = {}
        for h in H:
            if h[1] == 4:
                rows = struct.iter_unpack("<QQq", b[h[4]:h[4] + h[5]])
                self.rel[h[7]] = [(o, i & 0xffffffff, i >> 32, a) for o, i, a in rows]

    def data(self, i):
        return b"" if self.H[i][1] == 8 else self.b[self.H[i][4]:][:self.H[i][5]]

    def func(self, want):
        hit = [s for s in self.syms if s[0] == want and s[2]]
        assert len(hit) == 1, (want, len(hit))
        _, _, shn, val, sz = hit[0]
        rel = [(o - val, t, s, a) for o, t, s, a in self.rel.get(shn, []) if val <= o < val + sz]
        return self.data(shn)[val:val + sz], sorted(rel)


def same_data(T, O, shn, off, va, depth=0):
    """Compare source section data from off with the target data at va, following pointers."""
    d, rel = O.data(shn), {r[0]: r for r in O.rel.get(shn, [])}
    flags, entry = O.H[shn][2], O.H[shn][9]
    if flags & 0x20:  # SHF_STRINGS: one NUL-terminated string of a merged section
        end = d.index(b"\0", off) + 1
    elif flags & 0x10:  # SHF_MERGE: one constant of a merged section
        end = off + entry
    else:
        end = len(d)
    out, i = [], off
    while i < end:
        if i in rel:
            _, _, s, a = rel[i]
            nm, _, sh2, val, _ = O.syms[s]
            dst = T.rel.get(va + i - off)
            if sh2 == 0 or O.names[sh2].startswith(".text"):
                out.append(dict(pointer_to=nm or O.names[sh2], target=hex(dst) if isinstance(dst, int) else str(dst)))
            else:
                assert isinstance(dst, int) and depth < 4, (hex(va), dst)
                out += same_data(T, O, sh2, val + a, dst, depth + 1)
            i += 8
        else:
            j = i
            while j < end and j not in rel:
                j += 1
            got = T.at(va + i - off, j - i)
            assert got == d[i:j], f"data differs at {va + i - off:#x}: source {d[i:j][:40].hex()} target {got[:40].hex()}"
            out.append(dict(target=hex(va + i - off), bytes=j - i, value=d[i:j][:48].hex()))
            i = j
    return out


def operands(T, O, w, rel):
    """What each relocated field refers to, in the source object and in the target."""
    out = []
    for o, t, s, a in rel:
        disp, = struct.unpack("<i", T.at(w["start"] + o, 4))
        dst = w["start"] + o + 4 + disp
        nm, _, shn, val, _ = O.syms[s]
        rec = dict(offset=o, type=t, destination=hex(dst))
        if t in (9, 41, 42):
            g = T.rel.get(dst)
            rec.update(kind="got", symbol=nm, function=hex(g) if isinstance(g, int) else str(g))
        elif shn == 0 or O.names[shn].startswith(".text"):
            rec.update(kind="call", symbol=nm)
        else:
            rec.update(kind="data", equal=same_data(T, O, shn, val + a + 4, dst))
        out.append(rec)
    return out


def compile_(src, tmp):
    """Compile every crate in order. The object of the last one, after ThinLTO, is compared."""
    # With the rust-src component installed, rustc names inlined std code by its local path;
    # map it back to /rustc/<commit> as in node 115 (no effect without rust-src).
    vv = subprocess.run(["rustc", "+1.95.0", "-vV"], capture_output=True, text=True, check=True).stdout
    commit = next(l.split()[1] for l in vv.splitlines() if l.startswith("commit-hash:"))
    sysroot = subprocess.run(["rustc", "+1.95.0", "--print", "sysroot"], capture_output=True, text=True, check=True).stdout.strip()
    remap = ["--remap-path-prefix", f"{sysroot}/lib/rustlib/src/rust=/rustc/{commit}"]
    for c in CFG["crates"]:
        text = (src / c["source"]).read_text(encoding="utf-8")
        for mark, line in c.get("place_at_line", {}).items():
            head, tail = text.split(mark)
            text = head + "\n" * (line - 1 - head.count("\n")) + tail
        f = Path(tmp) / c["path"]
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(text, encoding="utf-8")
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name", c["name"], *CFG["flags"], *remap, *c["flags"], "-L", ".", c["path"]]
        p = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
        if p.returncode:
            raise SystemExit(" ".join(cmd) + "\n" + p.stderr[-3000:])
    last = CFG["crates"][-1]["name"]
    hit = [f for f in sorted(Path(tmp).glob(last + "." + last + ".*-cgu.*.rcgu.o"))]
    assert len(hit) == 1, hit
    return Obj(hit[0])


def build(T, src):
    with tempfile.TemporaryDirectory() as tmp:
        O = compile_(src, tmp)
        bodies, rels, ops = [], [], []
        for w in CFG["windows"]:
            body, rel = O.func(w["symbol"])
            want = T.at(w["start"], w["end"] - w["start"])
            assert len(body) == len(want), f"{w['start']:#x}: source {len(body)} B, target {len(want)} B"
            mask = {o + k for o, *_ in rel for k in range(4)}
            bad = [i for i in range(len(want)) if body[i] != want[i] and i not in mask]
            assert not bad, f"{w['start']:#x}: {len(bad)} non-relocation bytes differ"
            bodies.append(body)
            rels.append([dict(offset=o, width=4, type=t, addend=a) for o, t, _, a in rel])
            ops.append(operands(T, O, w, rel))
        return bodies, rels, ops


def document(T, bodies, rels, ops):
    wins, off = [], 0
    for w, body in zip(CFG["windows"], bodies):
        want = T.at(w["start"], w["end"] - w["start"])
        wins.append(dict(id=w["id"], label=w["label"], component=w["component"], target="node115", start=w["start"],
                         end=w["end"], target_body_sha256=sha(want), source_offset=off, source_body_sha256=sha(body),
                         raw_equal_bytes=sum(a == b for a, b in zip(body, want))))
        off += len(body)
    return dict(target_sha256=CFG["target_sha256"], windows=wins, relocations=rels, operands=ops)


def verify(T):
    doc = json.loads((HERE / "windows.json").read_text(encoding="utf-8"))
    blob = (HERE / "bodies.bin").read_bytes()
    n = raw = 0
    for w, rel in zip(doc["windows"], doc["relocations"]):
        size = w["end"] - w["start"]
        assert T.fde_end(w["start"]) == w["end"], "not a whole unwind entry"
        body, want = blob[w["source_offset"]:][:size], T.at(w["start"], size)
        assert sha(body) == w["source_body_sha256"] and sha(want) == w["target_body_sha256"], w["id"]
        mask = set(r["offset"] + k for r in rel for k in range(4))
        bad = [i for i in range(size) if body[i] != want[i] and i not in mask]
        assert not bad, (w["id"], bad[:8])
        r = sum(a == b for a, b in zip(body, want))
        assert r == w["raw_equal_bytes"], w["id"]
        n, raw = n + size, raw + r
        print("%#x..%#x %d B: 0 non-relocation differences, %d raw-equal bytes, %d relocations" % (w["start"], w["end"], size, r, len(rel)))
    print("total %d windows, %d B, %d raw-equal bytes" % (len(doc["windows"]), n, raw))
    return len(doc["windows"]), n, raw


def describe(o):
    if o["kind"] == "data":
        return ", ".join(x.get("value") or "fn " + x["pointer_to"] for x in o["equal"])
    return o["symbol"] + " " + o.get("function", "")


def main(argv):
    T = Target()
    if "--write" in argv or "--rebuild" in argv:
        one = build(T, HERE / "harness")
        assert one == build(T, HERE / "harness"), "two builds differ"
        text = json.dumps(document(T, *one), indent=1) + "\n"
        if "--write" in argv:
            (HERE / "windows.json").write_text(text, encoding="utf-8")
            (HERE / "bodies.bin").write_bytes(b"".join(one[0]))
        assert (HERE / "windows.json").read_text(encoding="utf-8") == text, "windows.json differs from the rebuild"
        assert (HERE / "bodies.bin").read_bytes() == b"".join(one[0]), "bodies.bin differs from the rebuild"
        print("two clean builds agree with the committed files; every data operand has equal content in #115")
        for w, ops in zip(CFG["windows"], one[2]):
            for o in ops:
                print("  %#x+%#x %s %s %s" % (w["start"], o["offset"], o["kind"], o["destination"], describe(o)))
    verify(T)
    if "--negative" in argv:
        for neg in CFG["negative"]:
            with tempfile.TemporaryDirectory() as tmp:
                for f in (HERE / "harness").iterdir():
                    (Path(tmp) / f.name).write_text(f.read_text(encoding="utf-8").replace(neg["replace"], neg["with"]), encoding="utf-8")
                try:
                    build(T, Path(tmp))
                except AssertionError as e:
                    print("negative control, %s: rejected: %s" % (neg["name"], e))
                else:
                    raise SystemExit("negative control passed: " + neg["name"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
