"""Place l1-shared relocation fields of node #115 from compiled content (RE-010, #3914).

No rule reads a displacement of an l1-shared window: every relocated field of every l1-shared
window is 0xCC in the image that the resolver sees. See README.md for the rules.

  verify.py                       check the packet (about 20 s)
  verify.py --extract NAME=DIR..  read fields and content again from harness builds and require equality
"""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry, require
from elftools.elf.elffile import ELFFile
from fde_extents import eh_frame_records
from packet_files import replaced

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET = str(HERE.relative_to(ROOT)) + "/"
NODE = ROOT / "artifacts/node/115/hl-node"
FILL = b"\xcc" * 4
sha = lambda b: hashlib.sha256(b).hexdigest()
WIDTH = 4


def _strict_object_pairs_225_0304(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def rows_of(window, cache={}):
    """relocation rows of a registry window"""
    q = window.get("relocations")
    if not q:
        return []
    if q["path"] not in cache:
        cache[q["path"]] = json.loads((ROOT / q["path"]).read_text())
    d = cache[q["path"]]
    for k in q["pointer"]:
        d = d[k]
    return d


class Target:
    def __init__(self, windows):
        self.raw = NODE.read_bytes()
        require(sha(self.raw) == SHA, "node digest")
        with NODE.open("rb") as f:
            e = ELFFile(f)
            sec = {s.name: s for s in e.iter_sections()}
            part = lambda n: (sec[n]["sh_addr"], self.raw[sec[n]["sh_offset"]:sec[n]["sh_offset"] + sec[n]["sh_size"]])
            self.base, self.text = part(".text")
            self.ro_base, self.ro = part(".rodata")
            dyn, got = sec[".dynsym"], sec[".got"]
            lo, hi = got["sh_addr"], got["sh_addr"] + got["sh_size"]
            self.imports, self.slots = collections.defaultdict(list), collections.defaultdict(list)
            for q in sec[".rela.dyn"].iter_relocations():
                if q["r_info_type"] == 6:
                    self.imports[dyn.get_symbol(q["r_info_sym"]).name].append(q["r_offset"])
                elif q["r_info_type"] == 8 and lo <= q["r_offset"] < hi:
                    self.slots[q["r_addend"]].append(q["r_offset"])
            self.plt = {dyn.get_symbol(q["r_info_sym"]).name: sec[".plt"]["sh_addr"] + 16 * (i + 1)
                        for i, q in enumerate(sec[".rela.plt"].iter_relocations())}
            self.bysize = collections.defaultdict(list)
            for r in eh_frame_records(self.raw)[1]:
                self.bysize[r["end"] - r["start"]].append(r["start"])
        blind, self.fields = bytearray(self.text), set()
        self.named = collections.defaultdict(list)
        for w in windows:
            m = re.search(r"\) (_rjem_\w+)$", w["label"])
            if m:
                self.named[m[1]].append(w["start"])
            if w["component"] != "l1-shared":
                continue
            # A field that an earlier or this packet placed is no longer a registry row.
            old, rows = w, list(rows_of(w))
            while old.get("prior_candidate"):
                old = old["prior_candidate"]
                rows += rows_of(old)
            for r in rows:
                o = w["start"] - self.base + r["offset"]
                blind[o:o + WIDTH] = FILL
                self.fields.add(o)
        self.blind, self.known = bytes(blind), {}
        require(all(self.blind[o:o + WIDTH] == FILL for o in self.fields), "blinding")

    def slot(self, address):
        return self.slots.get(address, [])

    def bodies(self, body, holes):
        """FDE starts whose blinded bytes equal the compiled body outside its own fields"""
        parts, at = [], 0
        for a, b in holes + [[len(body), len(body)]]:
            if a > at:
                parts.append((at, a))
            at = b
        return [s for s in self.bysize.get(len(body), ())
                if all(self.blind[s - self.base + a:s - self.base + b] == body[a:b] for a, b in parts)]

    def constants(self, data, align):
        out, p = [], self.ro.find(data)
        while p >= 0 and len(out) < 2:  # two places are already ambiguous
            if (self.ro_base + p) % align == 0:
                out.append(self.ro_base + p)
            p = self.ro.find(data, p + 1)
        return out

    def resolve(self, c):
        """Destination of the field before the addend, or None unless exactly one place fits."""
        key = json.dumps(c, sort_keys=True)
        if key not in self.known:
            self.known[key] = self.search(c)
        return self.known[key]

    def search(self, c):
        if c["rule"] == "import":
            found = self.imports.get(c["name"], [])
        elif c["rule"] == "stub":
            found = [self.plt[c["name"]]] if c["name"] in self.plt else []
        elif c["rule"] == "allocator":
            starts = self.named.get(c["name"], [])
            found = self.slot(starts[0]) if len(starts) == 1 else []
        elif c["rule"] == "body":
            found = [g for s in self.bodies(bytes.fromhex(c["body"]), c["holes"]) for g in self.slot(s)]
        elif c["rule"] == "constant":
            found = self.constants(bytes.fromhex(c["data"]), c["align"])
        else:
            raise ValueError("rule")
        return found[0] if len(found) == 1 else None


def place(target, content, record, body, answers=None):
    """Fill the fields of one window; answers overrides single destinations (controls)."""
    out = bytearray(body)
    for f in record["placed"]:
        c = content[f["content"]]
        at = (answers or {}).get(f["content"], target.resolve(c))
        require(at is not None, "ambiguous or absent destination")
        # GOT references name the slot; the object addend is -4 and the CPU adds the end of the field.
        value = at + f["addend"] - (record["start"] + f["offset"])
        out[f["offset"]:f["offset"] + WIDTH] = struct.pack("<i", value)
    return bytes(out)


# Extraction from a harness build -------------------------------------------------------------

class Objects:
    def __init__(self, directory):
        self.symbols = {}
        files = sorted(Path(directory).glob("release/deps/*.o")) + sorted(Path(directory).glob("*/release/deps/*.o"))
        for f in files:
            with f.open("rb") as h:
                if h.read(4) != b"\x7fELF":
                    continue
                e = ELFFile(h)
                table = e.get_section_by_name(".symtab")
                if table is None:
                    continue
                syms, secs, rel, data = list(table.iter_symbols()), list(e.iter_sections()), collections.defaultdict(list), {}
                for s in secs:
                    if s["sh_type"] == "SHT_RELA":
                        rel[s["sh_info"]] += [(r["r_offset"], r["r_info_type"], r["r_info_sym"], r["r_addend"]) for r in s.iter_relocations()]

                def ref(i):
                    y = syms[i]
                    local = y["st_info"]["bind"] == "STB_LOCAL" and y["st_shndx"] != "SHN_UNDEF"
                    section = y["st_info"]["type"] == "STT_SECTION"
                    return (f.name, y["st_shndx"], y["st_value"], 0 if section else y["st_size"]) if local else y.name

                for i, y in enumerate(syms):
                    n, kind = y["st_shndx"], y["st_info"]["type"]
                    if type(n) is not int or kind not in ("STT_FUNC", "STT_OBJECT", "STT_SECTION") or secs[n]["sh_type"] == "SHT_NOBITS":
                        continue
                    if n not in data:
                        data[n] = secs[n].data()
                    a = y["st_value"]
                    z = len(data[n]) if kind == "STT_SECTION" else y["st_size"]
                    rec = dict(bytes=data[n][a:a + z], section=secs[n].name, align=max(secs[n]["sh_addralign"], 1), function=kind == "STT_FUNC",
                               fields=[(o - a, t, ref(k), ad) for o, t, k, ad in rel[n] if a <= o < a + z])
                    self.symbols.setdefault(ref(i), rec)


def holes(fields):
    m = set()
    for o, t, _, _ in fields:
        m.update(range(o, o + (8 if t == 1 else 4)))
        if t in (41, 42):
            m.update(range(o - 3 if t == 42 else o - 2, o))
        if t in (19, 20, 21, 22, 23):
            m.update(range(max(0, o - 4), o + 12))
    out = []
    for i in sorted(m):
        if out and out[-1][1] == i:
            out[-1][1] = i + 1
        else:
            out.append([i, i + 1])
    return out


def harness_crates(packet):
    names = set()
    listed = subprocess.run(["git", "ls-files", "research/work-items/" + packet], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    for f in listed.split():
        if f.endswith("Cargo.toml") and "/vendor/" not in f:
            names.update(x.replace("-", "_") for x in re.findall(r'^name\s*=\s*"([^"]+)"', (ROOT / f).read_text(), re.M))
    return names


def describe(objects, own, kind, name, target):
    """Content of the referenced object, or None when the rules do not cover it."""
    r = objects.symbols.get(name)
    if kind == 9:
        if r is None:
            if type(name) is str and name in target.imports:
                return dict(rule="import", name=name)
            if name in ("mallocx", "rallocx", "sdallocx"):  # jemalloc's own names, never libc's
                name = "_rjem_" + name
            return dict(rule="allocator", name=name) if type(name) is str and name in target.named else None
        if not r["function"] or type(name) is not str or any(c in name for c in own):
            return None  # a harness type stands in for a node type: its instances prove nothing
        return dict(rule="body", body=r["bytes"].hex(), holes=holes(r["fields"]))
    if kind in (2, 4):
        if r is None:
            return dict(rule="stub", name=name) if type(name) is str and name in target.plt else None
        if r["section"].startswith(".rodata") and not r["fields"] and r["bytes"]:
            return dict(rule="constant", data=r["bytes"].hex(), align=r["align"])
    return None


def extract(target, windows, builds):
    records, content = [], {}
    for packet, directory in builds:
        objects, own = Objects(directory), harness_crates(packet)
        require(own, "harness crates of " + packet)
        sized = collections.defaultdict(list)
        for name, r in objects.symbols.items():
            if r["function"]:
                sized[len(r["bytes"])].append((str(name), r))
        for w in windows:
            w = base_window(w)
            if w["component"] != "l1-shared" or w["source"]["path"].split("/")[2] != packet or not w.get("relocations"):
                continue
            body = source_body(w)
            rows = {(r["offset"], r.get("kind", r.get("type")), r["addend"]) for r in rows_of(w)}
            # The registered compiled body picks the function, not the target.
            for _, r in sorted(sized[len(body)], key=lambda x: x[0]):
                gap = holes(r["fields"])
                clear = lambda b: b"".join(b[a:c] for a, c in zip([0] + [h[1] for h in gap], [h[0] for h in gap] + [len(b)]))
                if {(o, t, ad) for o, t, _, ad in r["fields"]} == rows and clear(r["bytes"]) == clear(body):
                    break
            else:
                continue
            placed = []
            for o, t, name, ad in sorted(r["fields"], key=lambda x: x[0]):
                c = describe(objects, own, t, name, target)
                if c is None or target.resolve(c) is None:
                    continue
                key = sha(json.dumps(c, sort_keys=True).encode())[:16]
                content[key] = c
                placed.append(dict(offset=o, addend=ad, content=key))
            if placed:
                records.append(dict(id=w["id"], start=w["start"], end=w["end"], placed=placed))
    return sorted(records, key=lambda r: r["start"]), dict(sorted(content.items()))


def base_window(w):
    """The registration this packet started from: the one below its own, or below the later relocation packets."""
    row = w
    while row is not None and not row["source"]["path"].startswith(PACKET):
        row = replaced(row)
    w = row or w
    while "prior_candidate" in w and (w["source"]["path"].startswith(PACKET) or re.search("relocations-(wave|final)", w.get("evidence", ""))):
        w = replaced(w)
    return w


def source_body(w):
    s = w["source"]
    b = (ROOT / s["path"]).read_bytes()[s["offset"]:s["offset"] + s["length"]]
    require(sha(b) == s["body_sha256"], "source digest " + w["id"])
    return b


def outcome(target, windows, records, content):
    """placed bodies, per-window rows; the target is read only here, after every destination is fixed"""
    by = {w["start"]: base_window(w) for w in windows}
    blob, rows = b"", []
    for r in records:
        w = by[r["start"]]
        require((w["id"], w["end"]) == (r["id"], r["end"]), "window " + r["id"])
        old = source_body(w)
        new = place(target, content, r, old)
        o = r["start"] - target.base
        real = target.text[o:o + len(new)]
        done = {f["offset"] for f in r["placed"]}
        left = [q for q in rows_of(w) if q["offset"] not in done]
        require(len(left) + len(done) == len(rows_of(w)), "placed field without a registry row")
        before, after = compare(old, real, rows_of(w)), compare(new, real, left)
        require(after["relocation_qualified"], "placed bytes differ in " + r["id"])
        rows.append(dict(id=r["id"], start=r["start"], end=r["end"], source_offset=len(blob), source_body_sha256=sha(new),
                         target_body_sha256=sha(real), raw_equal_before=before["raw_equal_bytes"],
                         raw_equal_after=after["raw_equal_bytes"], placed=r["placed"], relocations=left))
        blob += new
    return blob, rows


def altered(c):
    if c["rule"] == "constant":
        return dict(c, data=c["data"] + "5aa5" * 8)
    if c["rule"] != "body":
        return dict(c, name="absent " + c["name"])
    body, masked = bytearray.fromhex(c["body"]), {i for a, b in c["holes"] for i in range(a, b)}
    body[next(i for i in range(len(body)) if i not in masked)] ^= 0x80
    return dict(c, body=body.hex())


def controls(target, windows, records, content):
    by = {w["start"]: base_window(w) for w in windows}
    moved = flipped = 0
    for r in records:
        w = by[r["start"]]
        old, o = source_body(w), r["start"] - target.base
        real = target.text[o:o + len(old)]
        left = [q for q in rows_of(w) if q["offset"] not in {f["offset"] for f in r["placed"]}]
        new = place(target, content, r, old)
        for f in r["placed"]:
            c = f["content"]
            bad = place(target, content, r, old, {c: target.resolve(content[c]) + 8})
            require(not compare(bad, real, left)["relocation_qualified"], "moved destination accepted")
            moved += 1
        bit = bytearray(new)
        bit[r["placed"][0]["offset"]] ^= 1
        require(not compare(bytes(bit), real, left)["relocation_qualified"], "flipped bit accepted")
        flipped += 1
    for c in content.values():
        require(target.resolve(altered(c)) is None, "changed content still resolves")
    return dict(moved_destinations_rejected=moved, flipped_bits_rejected=flipped, changed_content_rejected=len(content))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--extract", nargs="+", metavar="PACKET=DIR")
    a.add_argument("--write", action="store_true")
    a = a.parse_args()
    windows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
    target = Target(windows)
    if a.extract:
        records, content = extract(target, windows, [x.split("=", 1) for x in a.extract])
    if a.write:
        blob, rows = outcome(target, windows, records, content)
        (HERE / "placed.bin").write_bytes(blob)
        (HERE / "content.json").write_text(json.dumps(content, indent=0, sort_keys=True) + "\n")
        (HERE / "records.json").write_text(json.dumps(dict(schema_version=1, target_sha256=SHA, records=rows), indent=1) + "\n")
    stored = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_225_0304)["records"]
    known = json.loads((HERE / "content.json").read_text())
    if a.extract:
        packets = {x.split("=", 1)[0] for x in a.extract}
        by = {w["start"]: base_window(w)["source"]["path"].split("/")[2] for w in windows}
        same = [dict(id=r["id"], start=r["start"], end=r["end"], placed=r["placed"]) for r in stored if by[r["start"]] in packets]
        require(records == same and all(known[k] == c for k, c in content.items()), "extraction differs from the packet")
        print("extracted again and equal:", len(records), "windows")
    blob, rows = outcome(target, windows, stored, known)
    require(rows == stored and blob == (HERE / "placed.bin").read_bytes(), "stored result differs")
    n = collections.Counter(known[f["content"]]["rule"] for r in rows for f in r["placed"])
    print("windows", len(rows), "bytes", len(blob), "fields placed", sum(n.values()), dict(sorted(n.items())))
    print("fields left masked", sum(len(r["relocations"]) for r in rows), "of", sum(len(r["relocations"]) + len(r["placed"]) for r in rows))
    print("raw-equal bytes", sum(r["raw_equal_before"] for r in rows), "->", sum(r["raw_equal_after"] for r in rows))
    print("blinded l1-shared fields", len(target.fields))
    print("controls", controls(target, windows, rows, known))


if __name__ == "__main__":
    main()
