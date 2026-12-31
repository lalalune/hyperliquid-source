#!/usr/bin/env python3
"""RE-005: place the relocations of 13 residual serialization bodies in node #115.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --check              relink the compiled RE-008 bodies and compare with the committed report
  rebuild.py --rebuild            also recompile both decoders and re-read the two public source lines
  rebuild.py --write              --rebuild, then write the packet outputs

--rebuild and --write need rustc 1.95.0 and the bincode 2.0.1 crate, from the cargo cache or --archive.

Two [u64; 4] decoders, ten Visitor::expecting bodies and one compact integer writer. Every destination
is fixed before a measured displacement is read. Earlier packets supply compiler output only (bodies,
relocation records, symbols, literals); the target addresses they list are not used.
The captured binary is parsed, never executed.
"""
import argparse
import bisect
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CROSS = HERE.parent / "RE-005-node115-bincode-fork-cross-cgu-reloc-placements"
LIMBS = HERE.parent / "RE-008-node115-consensus-signature-limbs"
CENSUS = HERE.parent / "RE-001-node115-first-party-byte-census"
SIGNING = HERE.parent / "RE-008-node115-consensus-signing-bindings"
PINS = {
    LIMBS / "bodies.bin": "b1f363371761cfdaee2b3e43940bf86bcfe0741fc6694f82110e5a38af21e00b",
    LIMBS / "records.json": "6a8f527d6dc6dff59309d74acfa505fac9c4c39308c27d6a8c402e763085001c",
    LIMBS / "limbs.rs": "9d1e0875f8a71d5e5d5adab87b0c5ba794fe66412ec631d56533394b14e185c2",
    CROSS / "source-code.bin": "8ae0b2341c171405e95909973340e7817069ae3535ec774dd6fc9f20b38989a0",
    CROSS / "facts.json": "9d2f9678ab4f82d2fa79d841e9dcbae4298abc139a910d0d211085e88f062fdd",
    CROSS / "inputs.json": "c270b4d92332b120f71dffe94ae4fd7142d4c28bc410c6cf29ab2b931f988d1e",
    CENSUS / "census.json": "0b2289270611f6c87289342be31876eed6f41578df31f5ec4cf652b8b5cbcbb8",
    CENSUS / "bodies.bin": "fb48925f9f64b38f5ffd063791180d37fe2cbc49df7b209c1bd6a3aa7bbc33b9",
    SIGNING / "records.json": "fc87a6830dbdcd9d757e6878e61da6074f0252a8420a63fbecb79fe41dffb2de",
    SIGNING / "rebuilt.hex": "ab870a896ba40c85c3e0d4d206eb5221bc10920c77d881a667a1025f77ba58fd",
}
ARCHIVE = "36eaf5d7b090263e8150820482d5d93cd964a81e4019913c972f4edcc6edb740"
FORK = "z_forks/bincode-fork/src/de/"
# limbs.rs expression -> the same expression in public bincode 2.0.1: (file, text it follows, text, token)
ANCHORS = {"unwrap": (".unwrap()", "impls.rs", "Decode<Context> for [T; N]", "result.unwrap()", "unwrap()"),
           "refund": ("d.bytes_read -= 8", "decoder.rs", "fn unclaim_bytes_read", "self.bytes_read -= n;", "self")}
THUNKS = (0x22f5be0, 0x22f5c20, 0x29b0550, 0x29b05d0, 0x44dc0f0, 0x44dc510, 0x50d93a0, 0x50d9500, 0x5b09670, 0x5b09810)
THUNK = bytes.fromhex("488b3e488b4608488b4018488d35")     # load writer and write_str, then lea of the literal
WRITER = 0x5821f30
NEAR = 0x1000


def check(ok, what):
    if not ok:
        raise ValueError(what)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path):
    data = path.read_bytes()
    check(sha(data) == PINS[path], f"pinned {path.name}")
    return data


def source_lines(archive):
    """Line and column of both expressions in the published MIT source."""
    check(sha(Path(archive).read_bytes()) == ARCHIVE, "bincode 2.0.1 archive")
    out = {}
    with tarfile.open(archive, "r:gz") as tar:
        for role, (_, file, after, text, token) in ANCHORS.items():
            src = tar.extractfile(f"bincode-2.0.1/src/de/{file}").read().decode()
            pos = src.index(text, src.index(after))
            line = src.count("\n", 0, pos) + 1
            column = pos + text.index(token) - src.rfind("\n", 0, pos)
            out[role] = dict(path=FORK + file, line=line, column=column)
    return out


def recompile(archive):
    """Run the RE-008 build functions and require the committed bodies and relocation records."""
    sys.path.insert(0, str(LIMBS))
    import replay_limbs as rl
    records, bodies = json.loads(pinned(LIMBS / "records.json"))["records"], pinned(LIMBS / "bodies.bin")
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        rl.prepare(Path(tmp), Path(archive))
        for rec in records:
            obj, size = rl.compile_body(Path(tmp), rec["upstream_collector"]), rec["end"] - rec["start"]
            _, idx = obj.function("5limbs", size)
            check(obj.body(idx) == bodies[rec["source_offset"]:rec["source_offset"] + size], "recompiled body")
            got = [(off, kind, add, name) for off, kind, add, name, _, _ in obj.relocs(idx)]
            want = [(r["offset"], r["type"], r["addend"], s["symbol"]) for r, s in zip(rec["relocations"], rec["sites"])]
            check([g[:3] for g in got] == [w[:3] for w in want], "recompiled relocations")
            check(all(g[3].removeprefix(".text.") == w[3] for g, w in zip(got, want)), "recompiled symbols")


class Linker:
    def __init__(self):
        self.v = runpy.run_path(str(CROSS / "rebuild.py"))
        self.im = self.v["Image"]((ROOT / self.v["TARGET"]).read_bytes())
        self.records = json.loads(pinned(LIMBS / "records.json"))["records"]
        self.bodies = pinned(LIMBS / "bodies.bin")
        self.local = pinned(LIMBS / "limbs.rs").decode().splitlines()
        self.placer = self.v["Placer"](self.im, json.loads(pinned(CROSS / "facts.json")),
                                       pinned(CROSS / "source-code.bin"), json.loads(pinned(CROSS / "inputs.json")))
        self.measured = self.placer.measured
        self.limbs, self.sources = self.records, {}
        for rec in self.limbs:
            at = rec["source_offset"]
            self.sources[rec["start"]] = self.bodies[at:at + rec["end"] - rec["start"]]
        census, bodies = json.loads(pinned(CENSUS / "census.json"))["records"], pinned(CENSUS / "bodies.bin")
        self.thunks = [next(r for r in census if r["start"] == va) for va in THUNKS]
        for rec in self.thunks:
            self.sources[rec["start"]] = bodies[rec["source_offset"]:rec["source_offset"] + 25]
        signing, text = json.loads(pinned(SIGNING / "records.json"))["records"], pinned(SIGNING / "rebuilt.hex").decode()
        self.writer = next(r for r in signing if r["start"] == WRITER)
        self.sources[WRITER] = bytes.fromhex(text)[self.writer["source_offset"]:][:self.writer["end"] - WRITER]
        self.records = self.limbs + self.thunks + [self.writer]
        check(all(r["start"] in self.measured for r in self.records), "measured bodies must not be evidence")

    def source(self, rec):
        body = self.sources[rec["start"]]
        check(sha(body) == rec["source_body_sha256"], "compiled body")
        return body

    def scalar_copies(self, rec):
        """Complete FDEs equal to the compiled u64 decoder outside its relocations."""
        twins = [va for va, body in self.placer.src.items() if sha(body) == rec["pic_word_sha256"]]
        check(twins, "compiled u64 decoder")
        found = {h for va in twins for h in self.im.hits(self.placer.src[va], self.placer.rows[va]["relocations"])}
        return sorted(found)

    def scalar(self, rec):
        """The copy whose outside call sites enclose this body; the ranges of the copies must be disjoint."""
        spans = []
        for c in self.scalar_copies(rec):
            sites = [p for p, o in self.im.callers(c) if o not in self.measured]
            check(len(sites) > 8, "outside call sites")
            spans.append((min(sites), max(sites), c))
        spans.sort()
        check(all(a[1] < b[0] for a, b in zip(spans, spans[1:])), "call ranges overlap")
        found = [c for lo, hi, c in spans if lo < rec["start"] < hi]
        check(len(found) == 1, f"u64 decoder copy for {rec['start']:#x}")
        return found[0]

    def roles(self, rec):
        """Role of each relocation from compiler records and limbs.rs text, without target addresses."""
        out = []
        for rel, site in zip(rec["relocations"], rec["sites"], strict=True):
            symbol, kind = site["symbol"], rel["type"]
            if kind == 4 and "u64$u20$as$u20$bincode_fork..Decode" in symbol:
                role = "scalar"
            elif kind == 9 and symbol in self.placer.pinned:
                role = "panic_slot"
            else:
                check(kind == 2 and symbol.startswith(".data.rel.ro") and site["source_path"] == "limbs.rs", "Location")
                text = self.local[site["source_line"] - 1][site["source_column"] - 1:]
                role, = [r for r, a in ANCHORS.items() if text.startswith(a[0].lstrip("."))]
            out.append((rel, role, symbol))
        return out

    def locations(self, rec, lines):
        """unwrap is unique in its block; both records are constants of one object, so refund is its neighbour."""
        unwrap, _ = self.placer.location(rec["start"], lines["unwrap"])
        copies = self.placer.location_copies(*(lines["refund"][k] for k in ("path", "line", "column")))
        near = sorted((abs(c - unwrap), c) for c in copies)
        check(near and near[0][0] < NEAR and (len(near) == 1 or near[1][0] >= 16 * NEAR), f"refund Location: {near}")
        return {"unwrap": unwrap, "refund": near[0][1]}

    def literal_copies(self, text):
        """Every copy of a literal in .rodata, except Serde's longer "<literal> with N element(s)" messages."""
        s = self.im.sec[".rodata"]
        pool = self.im.data[s["offset"]:s["offset"] + s["size"]]
        return [s["address"] + m.start() for m in re.finditer(re.escape(text.encode()) + rb"(?! with \d)", pool)]

    def outside_thunks(self):
        """(body, literal) of every outside function with the same 25-byte shape."""
        out = []
        for va in self.im.sizes[25]:
            body = self.im.body(va)
            if va not in self.measured and body.startswith(THUNK) and body[18] == 0xba:
                out.append((va, va + 18 + struct.unpack_from("<i", body, 14)[0]))
        return out

    def outside_users(self, va):
        """Functions outside the measured set whose lea reaches va."""
        data, off = self.im.data, self.im.off
        return [p for p in self.im._fields(".text", va - 4) if data[off(p) - 3] in (0x48, 0x4c)
                and data[off(p) - 2] == 0x8d and self.im.owner(p) not in self.measured | {None}]

    def literals(self):
        """One literal per thunk: single copy, or the copy in the block used by neighbouring thunks,
        or, for the last body, the copy that nothing else can be keeping in the link."""
        known, out = self.outside_thunks(), {}
        for text in sorted({r["expecting_string"] for r in self.thunks}):
            copies = self.literal_copies(text)
            bodies = [r["start"] for r in self.thunks if r["expecting_string"] == text]
            if len(copies) == 1:
                out.update({va: (copies[0], "single copy") for va in bodies})
                continue
            open_bodies, open_copies = list(bodies), list(copies)
            for va in bodies:
                i = bisect.bisect_left(known, (va, 0))
                near = sorted((min(abs(c - d) for _, d in known[i - 8:i + 8]), c) for c in copies)
                if near[0][0] < NEAR and near[1][0] >= 16 * NEAR:
                    out[va] = near[0][1], "only copy in the block used by the 16 nearest outside bodies"
                    open_bodies.remove(va)
                    open_copies.remove(near[0][1])
            check(len(open_bodies) == len(open_copies) == 1, f"unresolved copies of {text}")
            check(not self.outside_users(open_copies[0]) and open_copies[0] not in self.im.relative.values(),
                  "remaining copy has another user")
            out[open_bodies[0]] = open_copies[0], "remaining copy, which no outside code or pointer uses"
        return out

    def plan(self, rec, lines):
        if rec["start"] == WRITER:
            dest, _ = self.placer.reserve(WRITER, {})
            return [(rel, "reserve", dest) for rel in rec["relocations"]]
        if rec["start"] in THUNKS:
            rel, = rec["relocations"]
            check(struct.unpack_from("<I", self.source(rec), 19)[0] == len(rec["expecting_string"]), "literal length")
            return [(rel, "literal", self.literals()[rec["start"]][0])]
        fixed = self.locations(rec, lines)
        fixed["scalar"] = self.scalar(rec)
        return [(rel, role, fixed[role] if role in fixed else self.placer.pinned[symbol])
                for rel, role, symbol in self.roles(rec)]

    def place(self, rec, plan):
        code = bytearray(self.source(rec))
        for rel, _, dest in plan:
            at = rel["offset"]
            check(rel["width"] == 4 and code[at:at + 4] == bytes(4), "empty RELA field")
            struct.pack_into("<i", code, at, dest + rel["addend"] - (rec["start"] + at))
        return bytes(code)

    def link(self, lines):
        plans = [self.plan(r, lines) for r in self.records]     # all destinations first
        linked, rows = b"", []
        for rec, plan in zip(self.records, plans):
            code, va = self.place(rec, plan), rec["start"]
            target = self.im.body(va)
            check(self.im.ends[va] == rec["end"] and len(code) == len(target), "complete FDE")
            rows.append(dict(start=hex(va), end=hex(rec["end"]), bytes=len(code), raw_equal=code == target,
                             linked_offset=len(linked), source_sha256=rec["source_body_sha256"],
                             linked_sha256=sha(code), target_sha256=sha(target), placed=len(plan),
                             sites=[dict(offset=r["offset"], role=role, destination=hex(d)) for r, role, d in plan]))
            linked += code
        basis = {hex(va): dict(literal=hex(d), basis=why) for va, (d, why) in sorted(self.literals().items())}
        return dict(target_sha256=self.v["SHA256"], source_lines=lines, literals=basis, windows=rows,
                    controls=self.controls(plans, lines)), linked

    def controls(self, plans, lines):
        """Each wrong input must change the raw comparison."""
        n = dict(shifted=0, other_copy=0, swapped_slot=0, body_flip=0, wrong_line=0)
        texts = {d for r in self.thunks for d in self.literal_copies(r["expecting_string"])}
        slots = {d for p in plans for _, role, d in p if role == "panic_slot"}
        for rec, plan in zip(self.records, plans):
            target = self.im.body(rec["start"])
            check(self.place(rec, plan) == target, "linked body")
            others = {"scalar": self.scalar_copies(rec) if rec in self.limbs else (), "panic_slot": slots,
                      "literal": texts, "reserve": self.placer.reserves,
                      **{r: self.placer.location_copies(*(lines[r][k] for k in ("path", "line", "column"))) for r in ANCHORS}}
            for i, (rel, role, dest) in enumerate(plan):
                for name, wrong in [("shifted", dest + 8)] + [
                        ("swapped_slot" if role == "panic_slot" else "other_copy", d) for d in others[role] if d != dest]:
                    check(self.place(rec, plan[:i] + [(rel, role, wrong)] + plan[i + 1:]) != target, name)
                    n[name] += 1
            flipped = bytearray(self.place(rec, plan))
            flipped[22 if rec in self.limbs else 0] ^= 1        # limit mode immediate, or first opcode
            check(bytes(flipped) != target, "body flip")
            n["body_flip"] += 1
            for role in ANCHORS if rec in self.limbs else ():
                for delta in (-1, 1):
                    try:
                        self.locations(rec, {**lines, role: {**lines[role], "line": lines[role]["line"] + delta}})
                    except (ValueError, IndexError):
                        n["wrong_line"] += 1
                    else:
                        raise ValueError("accepted wrong line")
        return n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    for flag in ("--check", "--rebuild", "--write"):
        mode.add_argument(flag, action="store_true")
    ap.add_argument("--archive")
    args = ap.parse_args()
    if args.check:
        lines = json.loads((HERE / "linked-comparison.json").read_bytes())["source_lines"]
    else:
        archive = args.archive or next((Path.home() / ".cargo/registry/cache").glob("*/bincode-2.0.1.crate"))
        recompile(archive)
        lines = source_lines(archive)
    report, linked = Linker().link(lines)
    for name, data in (("linked-comparison.json", (json.dumps(report, indent=1, sort_keys=True) + "\n").encode()), ("linked-code.bin", linked)):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, f"{name} differs from committed output")
    for w in report["windows"]:
        print(w["start"], w["bytes"], "raw_equal", w["raw_equal"], f"{w['placed']}/{len(w['sites'])} placed")
    print("PASS rejected controls", json.dumps(report["controls"], sort_keys=True))


if __name__ == "__main__":
    main()
