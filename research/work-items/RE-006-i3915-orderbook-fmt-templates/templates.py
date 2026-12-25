"""Compare NUL-terminated merged .rodata strings that only orderbook code reaches with strings rustc 1.95.0 emits.

Adapted from research/work-items/RE-009-i3910-storage-fmt-templates/templates.py (component, probe crate l1,
file names of the orderbook book/slab panic Locations, and every registry shard counted as taken).

Static analysis only: the captured binary is read as data and never run.

  templates.py --scan          select the strings (target.json): format_args templates reached by RIP-relative
                               operands of registered orderbook windows, plus the l1/src/book* and l1/src/slab* file
                               names of the orderbook panic Locations (RE-006-i3915-orderbook-book-locations)
  templates.py --build DIR     write and build a probe crate that formats the same templates and names the files
  templates.py --objects DIR   split the probe .rodata.str1.1 sections into strings, write probe.bin and records.json
  templates.py --verify        recheck records.json, probe.bin and every referrer against #115
  templates.py --register      register one data window per string

Rust 1.95.0 encodes a format_args template as length-prefixed pieces (one byte below 0x80, or 0x80 and a u16)
and 0xc0 for each plain argument, then a NUL. A template without NUL bytes goes to a SHF_MERGE|SHF_STRINGS
section (.rodata.str1.1), as do the NUL-terminated panic Location file names; the linker keeps one copy of
each distinct string.
"""
import argparse, bisect, glob, hashlib, io, json, os, subprocess
from pathlib import Path

import capstone
import numpy as np
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = "research/work-items/RE-006-i3915-orderbook-fmt-templates"
LOCS = "research/work-items/RE-006-i3915-orderbook-book-locations/target.json"
COMPONENT = "orderbook"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/data-windows/orderbook-fmt-templates.json"
NL = chr(10)
MERGE_STRINGS = 0x32


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.data = NODE.read_bytes()
        if digest(self.data) != SHA:
            raise ValueError("target digest")
        elf = ELFFile(io.BytesIO(self.data))
        t, r = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
        self.text = (t["sh_addr"], t["sh_size"], t["sh_offset"])
        self.rodata = (r["sh_addr"], r["sh_addr"] + r["sh_size"])
        if r["sh_addr"] != r["sh_offset"]:
            raise ValueError(".rodata VA must equal file offset")

    def code(self, va, size):
        a, n, off = self.text
        return self.data[va - a + off:va - a + off + size]

    def unit(self, va):
        lo, hi = self.rodata
        end = self.data.index(b"\0", va)
        if not lo < va < end < hi:
            raise ValueError("string outside .rodata " + hex(va))
        return self.data[va:end + 1]

    def scan_refs(self, wanted):
        a, size, off = self.text
        lo = np.array(sorted(s for s, e in wanted), dtype=np.int64)
        hi = np.array([e for s, e in sorted(wanted)], dtype=np.int64)
        buf = np.frombuffer(self.data, dtype=np.uint8, count=size, offset=off)
        out = []
        step = 1 << 24
        for s in range(1, size - 4, step):
            n = min(step, size - 4 - s)
            b = buf[s:s + n + 3].astype(np.int64)
            v = b[:n] | (b[1:n + 1] << 8) | (b[2:n + 2] << 16) | (b[3:n + 3] << 24)
            v = np.where(v >= 1 << 31, v - (1 << 32), v)
            pos = np.arange(s, s + n, dtype=np.int64) + a
            tg = pos + 4 + v
            i = np.searchsorted(lo, tg, side="right") - 1
            ok = (i >= 0) & (tg < hi[np.clip(i, 0, None)]) & ((buf[s - 1:s - 1 + n] & 0xC7) == 0x05)
            out += [(int(p), int(t)) for p, t in zip(pos[ok], tg[ok])]
        return out


def windows():
    rows = []
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    files = set(glob.glob("research/byte-windows/*.json", root_dir=ROOT)) | set(index.get("shards", []))
    for f in ["research/byte-windows.json"] + sorted(f for f in files if (ROOT / f).exists()):
        doc = json.loads((ROOT / f).read_text())
        for w in doc.get("windows", []) if isinstance(doc, dict) else []:
            if isinstance(w, dict) and w.get("target") == "node115" and "start" in w:
                rows.append((w["start"], w["end"], w["component"], w.get("dependency"), w["id"]))
    return sorted(rows)


def data_extents():
    rows = []
    index = json.loads((ROOT / "research/data-windows.json").read_text())
    files = set(glob.glob("research/data-windows/*.json", root_dir=ROOT)) | set(index.get("shards", []))
    for f in ["research/data-windows.json"] + sorted(files):
        if f == SHARD or not (ROOT / f).exists():
            continue
        doc = json.loads((ROOT / f).read_text())
        for k in ("windows", "data_windows"):
            for w in (doc.get(k) or []) if isinstance(doc, dict) else []:
                if isinstance(w, dict) and w.get("target") == "node115" and isinstance(w.get("address"), int):
                    rows.append((w["address"], w["address"] + w["size"]))
    return sorted(rows)


def decode(unit):
    i, parts, args = 0, [], 0
    body = unit[:-1]
    while i < len(body):
        b = body[i]
        if b == 0xC0:
            parts.append("{}")
            args += 1
            i += 1
            continue
        if 1 <= b < 0x80:
            n, i = b, i + 1
        elif b == 0x80 and i + 3 <= len(body):
            n, i = body[i + 1] | body[i + 2] << 8, i + 3
            if n < 0x80:
                return None
        else:
            return None
        piece = body[i:i + n]
        if len(piece) != n:
            return None
        try:
            text = piece.decode()
        except UnicodeDecodeError:
            return None
        parts.append(text.replace("{", "{{").replace("}", "}}"))
        i += n
    return "".join(parts), args


def operands(node, start, end):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    for i in cs.disasm(node.code(start, end - start), start):
        if i.disp_size == 4 and any(op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP
                                    for op in i.operands):
            yield i.address + i.disp_offset, i.address + i.size + i.disp


def scan():
    node = Node()
    regs = windows()
    starts = [r[0] for r in regs]
    lo, hi = node.rodata
    seen = set()
    for s, e, comp, dep, wid in regs:
        if comp == COMPONENT:
            seen |= {t for _, t in operands(node, s, e) if lo <= t < hi and node.data[t - 1] == 0}
    taken = data_extents()
    tstarts = [x[0] for x in taken]

    def free(s, e):
        i = bisect.bisect_right(tstarts, e - 1) - 1
        return i < 0 or taken[i][1] <= s
    cands = {}
    for t in sorted(seen):
        try:
            unit = node.unit(t)
        except ValueError:
            continue
        d = decode(unit)
        if d and free(t, t + len(unit)):
            cands[t] = dict(kind="format template", text=d[0], args=d[1])
    for r in json.loads((ROOT / LOCS).read_text())["records"]:
        t = int(r["name_address"], 16)
        unit = node.unit(t)
        if unit != r["file"].encode() + b"\0" or node.data[t - 1] != 0 or not free(t, t + len(unit)):
            raise ValueError("file name " + hex(t))
        cands.setdefault(t, dict(kind="panic Location file name", text=r["file"], args=0, locations=[]))
        cands[t]["locations"].append(r["address"])
    refs = {}
    for p, t in node.scan_refs([(t, t + len(node.unit(t))) for t in cands]):
        refs.setdefault(t, []).append(p)
    rows, dropped = [], []
    for t, c in sorted(cands.items()):
        unit = node.unit(t)
        inner = sorted(p for x, ps in refs.items() if t < x < t + len(unit) for p in ps)
        sites = sorted(refs.get(t, []))
        owners = []
        for p in sites:
            i = bisect.bisect_right(starts, p) - 1
            w = regs[i] if i >= 0 and regs[i][0] <= p < regs[i][1] else None
            if w and (p, t) not in set(operands(node, w[0], w[1])):
                w = None
            owners.append(w)
        why = None
        if inner:
            why = "interior reference " + ",".join(map(hex, inner))
        elif c["kind"] == "format template" and not sites:
            why = "no referrer"
        elif any(w is None for w in owners):
            why = "referrer outside registered windows " + ",".join(hex(p) for p, w in zip(sites, owners) if w is None)
        elif any(w[2] != COMPONENT for w in owners):
            why = "referrer in windows of " + ",".join(sorted({w[2] for w in owners if w[2] != COMPONENT}))
        elif len({w[3] for w in owners}) > 1:
            why = "referrers mix dependency tags"
        row = dict(address=hex(t), size=len(unit), kind=c["kind"], text=c["text"], args=c["args"],
                   dependency=owners[0][3] if owners and owners[0] else None, referrers=[hex(p) for p in sites],
                   referrer_windows=sorted({w[4] for w in owners if w}), target_body_sha256=digest(unit))
        if "locations" in c:
            row["locations"] = c["locations"]
        (dropped if why else rows).append(dict(row, reason=why) if why else row)
    (HERE / "target.json").write_text(json.dumps(dict(target_sha256=SHA, strings=rows, dropped=dropped), indent=1) + NL)
    for r in rows:
        print("take", r["address"], r["size"], r["dependency"] or "first-party", len(r["referrers"]), json.dumps(r["text"]))
    for r in dropped:
        print("drop", r["address"], r["size"], json.dumps(r["text"])[:60], "--", r["reason"][:100])
    print(len(rows), "strings taken,", sum(r["size"] for r in rows), "B;", len(dropped), "dropped")


def rust_literal(text):
    out = []
    for ch in text:
        if ch in (chr(34), chr(92)):
            out.append(chr(92) + ch)
        elif ch == NL:
            out.append(chr(92) + "n")
        elif ord(ch) < 32:
            out.append(chr(92) + "u{%x}" % ord(ch))
        else:
            out.append(ch)
    return chr(34) + "".join(out) + chr(34)


def quote(s):
    return chr(34) + s + chr(34)


def build(directory):
    rows = json.loads((HERE / "target.json").read_text())["strings"]
    src = directory / "l1/src"
    src.mkdir(parents=True, exist_ok=False)
    (directory / "Cargo.toml").write_text(NL.join(["[workspace]", "members = [" + quote("l1") + "]",
                                                    "resolver = " + quote("2"), ""]))
    (directory / "l1/Cargo.toml").write_text(NL.join(["[package]", "name = " + quote("l1"),
                                                       "version = " + quote("0.1.0"), "edition = " + quote("2021"), ""]))
    lib = ["use core::fmt::Write;"]
    names = sorted(r["text"] for r in rows if r["kind"] == "panic Location file name")
    for i, f in enumerate(names):
        lib.append(chr(35) + "[path = %s] pub mod m%d;" % (quote(f[len("l1/src/"):]), i))
        (directory / f).parent.mkdir(parents=True, exist_ok=True)
        (directory / f).write_text(chr(35) + "[inline(never)] pub fn here() -> &'static core::panic::Location<'static> "
                                  "{ core::panic::Location::caller() }" + NL)
    for i, r in enumerate(r for r in rows if r["kind"] == "format template"):
        lib.append(chr(35) + "[inline(never)] pub fn t%d(o: &mut String, a: u64) { let _ = write!(o, %s%s); }"
                   % (i, rust_literal(r["text"]), "".join(", a" for _ in range(r["args"]))))
    (src / "lib.rs").write_text(NL.join(lib) + NL)
    env = dict(os.environ, CARGO_INCREMENTAL="0", RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"], cwd=directory, env=env, check=True)


def probe_strings(directory):
    found = set()
    for path in sorted(directory.glob("target/release/deps/l1-*.rcgu.o")):
        data = path.read_bytes()
        if data[:4] != b"\x7fELF":
            continue
        for s in ELFFile(io.BytesIO(data)).iter_sections():
            if (s["sh_type"] == "SHT_PROGBITS" and s["sh_flags"] & MERGE_STRINGS == MERGE_STRINGS
                    and s["sh_entsize"] == 1):
                body, start = s.data(), 0
                while start < len(body):
                    end = body.index(b"\0", start)
                    found.add(body[start:end + 1])
                    start = end + 1
    return found


def objects(directory):
    target = json.loads((HERE / "target.json").read_text())
    found = probe_strings(directory)
    blob, offsets = b"", {}
    for unit in sorted(found):
        offsets[unit] = len(blob)
        blob += unit
    by_digest = {digest(u): u for u in found}
    rows = []
    for r in target["strings"]:
        unit = by_digest.get(r["target_body_sha256"])
        if unit is None:
            raise ValueError("probe lacks " + r["address"] + " " + json.dumps(r["text"]))
        rows.append(dict(r, source_offset=offsets[unit], source_body_sha256=digest(unit)))
    (HERE / "probe.bin").write_bytes(blob)
    (HERE / "records.json").write_text(json.dumps(dict(target_sha256=SHA, probe_sha256=digest(blob),
                                                       probe_strings=len(found), records=rows), indent=1) + NL)
    print("probe merged strings", len(found), "hold all", len(rows), "selected #115 strings,",
          sum(r["size"] for r in rows), "B")


def verify():
    node = Node()
    doc = json.loads((HERE / "records.json").read_text())
    blob = (HERE / "probe.bin").read_bytes()
    if digest(blob) != doc["probe_sha256"]:
        raise ValueError("probe.bin digest")
    regs = {r[4]: r for r in windows()}
    equal = 0
    for r in doc["records"]:
        va, n = int(r["address"], 16), r["size"]
        unit = node.unit(va)
        body = blob[r["source_offset"]:r["source_offset"] + n]
        if len(unit) != n or node.data[va - 1] != 0 or digest(unit) != r["target_body_sha256"]:
            raise ValueError("extent " + r["address"])
        if r["kind"] == "format template":
            if decode(unit) != (r["text"], r["args"]):
                raise ValueError("decode " + r["address"])
            ops = set()
            for wid in r["referrer_windows"]:
                s, e, comp, dep, _ = regs[wid]
                if comp != COMPONENT or dep != r["dependency"]:
                    raise ValueError("owner " + wid)
                ops |= {p for p, t in operands(node, s, e) if t == va}
            if ops != {int(p, 16) for p in r["referrers"]}:
                raise ValueError("referrers " + r["address"])
        elif unit != r["text"].encode() + b"\0":
            raise ValueError("file name " + r["address"])
        equal += body == unit
        print(r["address"], n, "B raw_equal", body == unit, r["dependency"] or "first-party", json.dumps(r["text"]))
    print(equal, "of", len(doc["records"]), "strings raw-equal,", sum(r["size"] for r in doc["records"]), "B")
    return equal


def register():
    doc = json.loads((HERE / "records.json").read_text())
    rows = []
    for r in doc["records"]:
        va = int(r["address"], 16)
        w = dict(id="node115-ob-str-%x" % va, target="node115", component=COMPONENT,
                 label="%s %s (%#x)" % (r["kind"], json.dumps(r["text"])[:80], va),
                 section=".rodata", address=va, size=r["size"], target_body_sha256=r["target_body_sha256"],
                 source=dict(path=REL + "/probe.bin", encoding="binary", offset=r["source_offset"],
                             length=r["size"], body_sha256=r["source_body_sha256"]),
                 source_kind="rustc 1.95.0 probe .rodata.str1.1 merged string (text decoded from #115)",
                 boundary_basis="Whole NUL-terminated merged string: NUL before it, its own NUL ends it, no interior reference",
                 evidence=REL + "/records.json", relocations=None)
        if r["dependency"]:
            w["dependency"] = r["dependency"]
        rows.append(w)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows), separators=(",", ":")) + NL)
    path = ROOT / "research/data-windows.json"
    reg = json.loads(path.read_text())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    for name in ("probe.bin", "records.json"):
        reg["evidence_sha256"][REL + "/" + name] = digest((HERE / name).read_bytes())
    path.write_text(json.dumps(reg, indent=2) + NL)
    print("registered", len(rows), "data windows", sum(r["size"] for r in rows), "B")


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--scan", action="store_true")
    mode.add_argument("--build", type=Path)
    mode.add_argument("--objects", type=Path)
    mode.add_argument("--verify", action="store_true")
    mode.add_argument("--register", action="store_true")
    args = parser.parse_args()
    if args.scan:
        return scan()
    if args.build:
        return build(args.build.resolve())
    if args.objects:
        return objects(args.objects.resolve())
    if args.register:
        return register()
    verify()


if __name__ == "__main__":
    main()
