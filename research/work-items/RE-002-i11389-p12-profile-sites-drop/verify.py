#!/usr/bin/env python3
"""Static #115 comparison of the std hashbrown table drop of the net_utils profiled-lock Sites map in targets.json against a rustc 1.95.0 harness build.

  verify.py             check the committed bodies and every relocation destination against #115
  verify.py --build     also rebuild the harness and require the same bodies
  verify.py --controls  rebuild with each source change in targets.json, report which windows stop matching
  verify.py --write     rebuild and rewrite bodies.bin and records.json

Only cargo/rustc/cc run. The captured ELF is read, never executed; the harness is never run."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
CONF = json.loads((HERE / "targets.json").read_text())
GOT = (9, 41, 42)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def headers(d):
    off = struct.unpack_from("<Q", d, 40)[0]
    n, names = struct.unpack_from("<HH", d, 60)
    h = [struct.unpack_from("<IIQQQQIIQQ", d, off + i * 64) for i in range(n)]
    tab = h[names][4]
    return [(d[tab + s[0]:d.index(0, tab + s[0])].decode(),) + s[1:] for s in h]


class Node:
    def __init__(self):
        self.d = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        check(sha(self.d) == SHA, "node 115 SHA-256")
        self.secs = [s for s in headers(self.d) if s[3] and s[1] != 8]
        self.ends = dict((f["start"], f["end"]) for f in eh_frame_records(self.d)[1])
        by = dict((s[0], s) for s in self.secs)
        sym, st = by[".dynsym"], by[".dynstr"]
        self.slots = {}
        for name in (".rela.dyn", ".rela.plt"):
            if name in by:
                r = by[name]
                for va, info, add in struct.iter_unpack("<QQq", self.d[r[4]:r[4] + r[5]]):
                    i, nm = info >> 32, None
                    if i:
                        o = st[4] + struct.unpack_from("<I", self.d, sym[4] + i * 24)[0]
                        nm = self.d[o:self.d.index(0, o)].decode()
                    self.slots[va] = (info & 0xffffffff, nm, add)
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = list(reg["windows"])
        for shard in reg["shards"]:
            rows += json.loads((ROOT / shard).read_text())["windows"]
        self.labels = dict((w["start"], w["id"]) for w in rows if w["target"] == "node115")

    def read(self, va, n):
        for s in self.secs:
            if s[3] <= va and va + n <= s[3] + s[5]:
                return self.d[s[4] + va - s[3]:s[4] + va - s[3] + n]
        raise ValueError(hex(va))

    def stub(self, va):
        """Dynamic symbol name behind a PLT stub, or None."""
        for s in self.secs:
            if s[0].startswith(".plt") and s[3] <= va < s[3] + s[5]:
                code = self.read(va, 16)
                i = code.index(bytes([255, 37]))
                return self.slots[va + i + 6 + struct.unpack_from("<i", code, i + 2)[0]][1]
        return None

    def copies(self, a, b):
        """True when two #115 functions have one length and equal bytes outside rel32 and RIP-relative fields."""
        from capstone import CS_ARCH_X86, CS_MODE_64, Cs
        n = self.ends.get(a, a) - a
        if n <= 0 or self.ends.get(b, b) - b != n:
            return False
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        bodies = []
        for va in (a, b):
            out = bytearray(self.read(va, n))
            for i in md.disasm(bytes(out), va):
                o = i.address - va
                if i.bytes[0] in (0xe8, 0xe9) and i.size == 5 or i.bytes[0] == 0x0f and i.size == 6 and 0x80 <= i.bytes[1] <= 0x8f:
                    out[o + i.size - 4:o + i.size] = bytes(4)
                elif "rip" in i.op_str:
                    out[o + i.disp_offset:o + i.disp_offset + 4] = bytes(4)
            bodies.append(bytes(out))
        return bodies[0] == bodies[1]

    def code(self, va):
        if va in self.ends:
            return "%#x (%d B)" % (va, self.ends[va] - va)
        return "%#x (no FDE starts here)" % va


def functions(path, shared):
    """Yield (symbol, body, relocations with their harness-side meaning) for each function in one object.

    shared maps data symbols defined in any object to their contents, for references across codegen units."""
    d = path.read_bytes()
    if d[:4] != bytes([127, 69, 76, 70]):
        return
    h = headers(d)
    tabs = [s for s in h if s[1] == 2]
    if not tabs:
        return
    tab, strs = tabs[0], h[tabs[0][6]]
    syms = list(struct.iter_unpack("<IBBHQQ", d[tab[4]:tab[4] + tab[5]]))
    rela = {}
    for s in h:
        if s[1] == 4:
            rela.setdefault(s[7], []).extend(struct.iter_unpack("<QQq", d[s[4]:s[4] + s[5]]))

    def name(i):
        o = strs[4] + syms[i][0]
        return d[o:d.index(0, o)].decode("latin1")

    def meaning(i, kind, add):
        _, info, _, ndx, val, size = syms[i]
        n = name(i)
        if ndx == 0 and kind not in GOT and n in shared:
            return dict(shared[n](), addend=add)
        if kind in GOT:
            return dict(kind="got", symbol=n, addend=add)
        if ndx == 0 or info & 15 == 2 or (ndx < len(h) and h[ndx][2] & 4):
            if info & 15 == 3:
                base = add + 4
                hit = [name(j) for j, s in enumerate(syms) if s[1] & 15 == 2 and s[3] == ndx and s[4] == base]
                return dict(kind="code", symbol=hit[0] if hit else "code section", addend=-4)
            return dict(kind="code", symbol=n, addend=add)
        sec = h[ndx]
        if info & 15 == 3:
            val, size, add = add + 4, sec[5] - add - 4, -4
        if CONF.get("data_sizes", {}).get(sec[0]):
            size = CONF["data_sizes"][sec[0]]
        if sec[0].startswith(".rodata.cst"):
            size = int(sec[0][11:])
        check(0 <= val and 0 < size <= 65536, ("data symbol", n, sec[0], val, size))
        blob = bytes(sec[5]) if sec[1] == 8 else d[sec[4]:sec[4] + sec[5]]
        pointers = sorted(o - val for o, _, _ in rela.get(ndx, []) if val <= o < val + size)
        return dict(kind="data", symbol=n or sec[0], addend=add, bytes=blob[val:val + size].hex(), pointers=pointers)

    for i, (_, info, _, ndx, val, size) in enumerate(syms):
        if info & 15 == 1 and info >> 4 and 0 < ndx < len(h) and size:
            shared[name(i)] = lambda i=i: meaning(i, 2, -4)
        if info & 15 == 2 and 0 < ndx < len(h) and size:
            sec, rels = h[ndx], []
            for off, rinfo, add in rela.get(ndx, []):
                if val <= off < val + size:
                    kind = rinfo & 0xffffffff
                    rels.append((off - val, kind, rinfo >> 32, add))
            rels.sort()
            yield name(i), d[sec[4] + val:sec[4] + val + size], rels, meaning


def remaps():
    """Map each registry crate directory onto the z_vendor path #115's panic locations carry."""
    home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    out = []
    for crate, vendored in sorted(CONF.get("remap", {}).items()):
        dirs = sorted(home.glob("registry/src/*/" + crate))
        check(len(dirs) == 1, ("registry source", crate, dirs))
        out.append("--remap-path-prefix=%s=%s" % (dirs[0], CONF["vendor_root"] + vendored))
    return out


def build(change=None):
    """Build in place (the path patches point into src/), or from a changed sibling copy for a control."""
    ws = HERE / "harness"
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR") or str(ROOT / "work")) as tmp:
        if change:
            ws = HERE / ("control-%d" % os.getpid())
            shutil.copytree(HERE / "harness", ws)
        try:
            if change:
                p = ws / change["file"]
                text = p.read_text()
                check(change["old"] in text, ("control text", change["old"]))
                p.write_text(text.replace(change["old"], change["new"]))
            env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS=" ".join(["-Csave-temps"] + remaps()))
            env.pop("CARGO_ENCODED_RUSTFLAGS", None)
            cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q", "--target", TRIPLE]
            run = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True)
            check(run.returncode == 0, run.stderr[-3000:])
            found, shared = {}, {}
            for path in sorted((Path(tmp) / TRIPLE / "release/deps").glob(CONF["objects"])):
                for sym, body, rels, meaning in functions(path, shared):
                    found.setdefault(len(body), []).append((sym, body, rels, meaning))
            return found
        finally:
            if change:
                shutil.rmtree(ws)


def fields(rels):
    return [dict(offset=r[0], type=r[1], width=4, addend=0) for r in rels]


def zeroed(body, rels):
    out = bytearray(body)
    for r in rels:
        out[r[0]:r[0] + 4] = bytes(4)
    return bytes(out)


def pick(node, found, t):
    """The harness function that equals the target outside its own relocation fields, or None."""
    actual = node.read(t["va"], t["size"])
    hits = []
    for sym, body, rels, meaning in found.get(t["size"], []):
        if t["symbol"] in sym and all(r[1] in (2, 4) + GOT for r in rels):
            if compare(body, actual, fields(rels))["relocation_qualified"]:
                hits.append((len(rels), sym, body, rels, meaning))
    if not hits:
        return None
    hits.sort(key=lambda x: (x[0], x[1]))
    if len(hits) > 1 and hits[0][:2] == hits[1][:2]:
        raise ValueError('ambiguous harness function')
    return hits[0]


def destinations(node, t, actual, rels):
    """Decode every relocation field in #115 and compare it with what the harness relocation means."""
    va, notes, seen = t["va"], [], {}
    for r in rels:
        m, off = r["meaning"], r["offset"]
        dest = va + off + struct.unpack_from("<i", actual, off)[0] - m["addend"]
        at = "+%#x %s " % (off, m["kind"])
        if m["kind"] == "code":
            first = seen.setdefault(m["symbol"], dest)
            if first != dest:
                check(node.copies(first, dest), ("one harness callee, two #115 callees that differ", hex(va), m["symbol"]))
                notes.append(at + "%s: second #115 copy %s equals %#x outside its relocation fields" % (m["symbol"], node.code(dest), first))
            stub = node.stub(dest)
            if stub:
                check(stub == m["symbol"], ("PLT symbol", hex(va), off, stub, m["symbol"]))
                notes.append(at + "%s -> PLT stub %#x of the same dynamic symbol" % (stub, dest))
                continue
            check(dest in node.ends or dest in node.labels, ("callee is not a function start", hex(va), off, hex(dest)))
            notes.append(at + "%s -> %s" % (m["symbol"], node.code(dest)))
        elif m["kind"] == "got":
            kind, nm, add = node.slots[dest]
            if kind == 6:
                check(nm.split("@")[0] == m["symbol"], ("GOT symbol", hex(va), off, nm, m["symbol"]))
                notes.append(at + "%s -> slot %#x GLOB_DAT %s" % (m["symbol"], dest, nm))
            else:
                check(kind == 8, ("GOT slot type", kind))
                check(seen.setdefault(m["symbol"], add) == add, ("one harness symbol, two #115 targets", hex(va), m["symbol"]))
                notes.append(at + "%s -> slot %#x RELATIVE %s" % (m["symbol"], dest, node.code(add)))
        else:
            want = bytes.fromhex(m["bytes"])
            have = node.read(dest, len(want))
            skip = set(o for p in m["pointers"] for o in range(p, p + 8))
            same = all(a == b for i, (a, b) in enumerate(zip(want, have)) if i not in skip)
            why = t.get("data_differs", {}).get("%#x" % off)
            check(same or why, ("data differs", hex(va), hex(off), want[:64], have[:64]))
            text = all(32 <= c < 127 for c in want[:40]) and not m["pointers"]
            shown = want[:40].decode() if text else want[:24].hex()
            tail = "equal" if same else "DIFFERENT (%s)" % why
            notes.append(at + "%r, %d B, %d pointer fields not compared, at %#x: %s" % (shown, len(want), len(m["pointers"]), dest, tail))
    return notes


def evaluate(node, t, body, rels):
    va, n = t["va"], t["size"]
    check(node.ends.get(va) == va + n, ("FDE extent", hex(va), node.ends.get(va)))
    actual = node.read(va, n)
    fl = [dict(offset=r["offset"], type=r["type"], width=4, addend=0) for r in rels]
    res = compare(body, actual, fl)
    check(res["relocation_qualified"], (hex(va), res["non_relocation_difference_offsets"][:20]))
    masked = set(o for r in rels for o in range(r["offset"], r["offset"] + 4))
    check(all(body[o] == 0 for o in masked), "archived relocation fields are zero")
    for i in range(0, n, max(1, n // 97)):
        bad = bytearray(body)
        bad[i] ^= 1
        check(compare(bytes(bad), actual, fl)["relocation_qualified"] == (i in masked), ("mutation", i))
    for c in t.get("call_sites", []):
        site = int(c, 16)
        insn = node.read(site, 5)
        check(insn[0] in (0xe8, 0xe9) and site + 5 + struct.unpack("<i", insn[1:])[0] == va, ("call site", c))
    notes = destinations(node, t, actual, rels)
    res.pop("raw_difference_offsets")
    res.pop("non_relocation_difference_offsets")
    return res, notes


def holds(node, found, t):
    hit = pick(node, found, t)
    if hit is None:
        return False
    _, _, body, rels, meaning = hit
    try:
        evaluate(node, t, zeroed(body, rels), [dict(f, meaning=meaning(r[2], r[1], r[3])) for f, r in zip(fields(rels), rels)])
    except ValueError:
        return False
    return True


def controls(node, targets):
    base = build()
    check(all(holds(node, base, t) for t in targets), "the committed harness must match first")
    print("committed harness: %d/%d windows match" % (len(targets), len(targets)))
    for c in CONF["controls"]:
        found = build(c)
        lost = [t["start"] for t in targets if not holds(node, found, t)]
        check(len(lost) >= c.get("min_lost", 1), ("control did not break anything", c["why"]))
        print("control: %s: %d/%d windows still match; lost: %s" % (c["why"], len(targets) - len(lost), len(targets), " ".join(lost) or "none"))


def rebuild(node, targets, write):
    found, blob, where, records = build(), bytearray(), {}, []
    for t in targets:
        hit = pick(node, found, t)
        check(hit is not None, ("no matching harness function", t["start"], t["size"], t["label"]))
        _, sym, body, rels, meaning = hit
        body = zeroed(body, rels)
        if body not in where:
            where[body] = len(blob)
            blob += body
        full = [dict(f, meaning=meaning(r[2], r[1], r[3])) for f, r in zip(fields(rels), rels)]
        res, notes = evaluate(node, t, body, full)
        rec = dict(start=t["va"], end=t["va"] + t["size"], start_va=t["start"])
        rec.update((k, t[k]) for k in ("label", "component", "dependency", "context", "call_sites") if k in t)
        rec.update(source_symbol=sym, source_offset=where[body], source_body_sha256=sha(body),
                   target_body_sha256=sha(node.read(t["va"], t["size"])), comparison=res, destinations=notes, relocations=full)
        records.append(rec)
    if write:
        doc = dict(target_sha256=SHA, toolchain="rustc 1.95.0",
                   note="bodies.bin holds harness bodies with every relocation field zeroed; no #115 bytes are copied into it",
                   records=records)
        (HERE / "bodies.bin").write_bytes(bytes(blob))
        (HERE / "records.json").write_text(json.dumps(doc, indent=1) + chr(10))
    check((HERE / "bodies.bin").read_bytes() == bytes(blob), "rebuild differs from the committed bodies.bin")


def main():
    args = sys.argv[1:]
    check(args in ([], ["--build"], ["--controls"], ["--write"]), "usage: verify.py [--build | --controls | --write]")
    node, targets = Node(), CONF["targets"]
    for t in targets:
        t["va"] = int(t["start"], 16)
    check(len(set(t["va"] for t in targets)) == len(targets), "duplicate target")
    if args == ["--controls"]:
        return controls(node, targets)
    if args:
        rebuild(node, targets, args == ["--write"])
    records = json.loads((HERE / "records.json").read_text())["records"]
    blob = (HERE / "bodies.bin").read_bytes()
    check([r["start"] for r in records] == [t["va"] for t in targets], "records cover targets.json")
    total = same = 0
    for t, r in zip(targets, records):
        body = blob[r["source_offset"]:r["source_offset"] + t["size"]]
        check(sha(body) == r["source_body_sha256"], "body digest")
        res, notes = evaluate(node, t, body, r["relocations"])
        check(res == r["comparison"] and notes == r["destinations"], ("recorded comparison", t["start"]))
        total += res["bytes"]
        same += res["equal_non_relocation_bytes"]
        print("%s %d B, non-relocation %d/%d, %d relocations: %s" % (t["start"], t["size"], res["equal_non_relocation_bytes"],
              res["non_relocation_bytes"], len(r["relocations"]), t["label"]))
        for n in notes:
            print("    " + n)
    print("PASS %d windows, %d B, %d distinct bodies, %d non-relocation bytes equal, every relocation destination decoded%s" % (
        len(targets), total, len(set(r["source_body_sha256"] for r in records)), same, "; harness rebuilt" if args else ""))


if __name__ == "__main__":
    main()
