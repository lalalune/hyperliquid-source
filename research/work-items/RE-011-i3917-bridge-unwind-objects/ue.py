"""RE-011 #3917: compare the unwind and exception records of bridge code windows with those in compiled objects.

Each object directory holds the final codegen objects (.o) that the recipes in objects.json build from committed
packet sources. For every STT_FUNC symbol of an object, the registered bridge node115 windows of the same length
whose bytes are equal outside the relocation fields of the symbol are paired with it. For each pair this compares
the CIE (augmentation, alignment factors, return register, initial instructions), the CFA instructions of the FDE
and the call-site table of the exception table (start, length, landing pad, action) with the #115 records.

  python3 ue.py OBJDIR           recompute from the objects and check records.json
  python3 ue.py OBJDIR --write   rewrite records.json
  python3 ue.py                  no objects: recompute the #115 side of every recorded pair and check records.json
The capture and the objects are read as data and never run.
"""
import argparse, hashlib, io, json, struct, sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

KNOWN = {}
BULK = ROOT / "research/work-items/RE-002-node115-unwind-comparison/results.tsv"


def bulk():
    """Starts (int) of functions the RE-002 bulk unwind comparison already reports, with its result."""
    out = {}
    for line in BULK.read_text().splitlines()[1:]:
        f = line.split("\t")
        out[int(f[0], 16)] = f[1]
    return out


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def cie_fields(data, at):
    """CIE at offset at of data (its length word): header fields and initial instructions."""
    length = struct.unpack_from("<I", data, at)[0]
    end, body = at + 4 + length, at + 8
    stop = data.index(b"\0", body + 1)
    aug = data[body + 1:stop].decode()
    code, pos = uleb(data, stop + 1)
    align, pos = uleb(data, pos)
    ra, pos = data[pos], pos + 1
    n, pos = uleb(data, pos)
    return dict(augmentation=aug, code_align=code, data_align_raw=align, ra=ra, personality="P" in aug,
                augmentation_bytes=n, instructions=data[pos + n:end].rstrip(b"\0").hex())


def fde_instructions(data, at):
    length = struct.unpack_from("<I", data, at)[0]
    end = at + 4 + length
    n, pos = uleb(data, at + 16)
    return data[pos + n:end].rstrip(b"\0").hex()


def call_sites(data, at, size):
    if data[at] != 0xFF:
        raise ValueError("landing-pad base present")
    types, at = data[at + 1], at + 2
    type_end = None
    if types != 0xFF:
        offset, at = uleb(data, at)
        type_end = at + offset
    if data[at] != 1:
        raise ValueError("call sites are not uleb128")
    length, at = uleb(data, at + 1)
    end, sites = at + length, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        if row[0] + row[1] > size or row[2] >= size:
            raise ValueError("call site outside its function")
        sites.append(row)
    return dict(type_encoding=types, call_sites=sites, action_and_type_bytes=None if type_end is None else type_end - end)


class Node:
    def __init__(self):
        self.data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if hashlib.sha256(self.data).hexdigest() != SHA:
            raise ValueError("target digest")
        elf = ELFFile(io.BytesIO(self.data))
        self.segments = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        _, fdes = eh_frame_records(self.data)
        self.fdes = {f["start"]: f for f in fdes}

    def off(self, va):
        for v, o, z in self.segments:
            if v <= va < v + z:
                return o + va - v
        raise ValueError("unmapped %#x" % va)

    def read(self, va, n):
        o = self.off(va)
        return self.data[o:o + n]

    def record(self, start, size):
        f = self.fdes.get(start)
        if f is None or f["end"] - start != size:
            raise ValueError("%#x: no unwind record of length %d" % (start, size))
        lsda = None if f["lsda"] is None else call_sites(self.data, self.off(f["lsda"]), size)
        return dict(cie=cie_fields(self.data, self.off(f["cie"])), fde_instructions=fde_instructions(self.data, self.off(f["fde"])), lsda=lsda)


class Obj:
    def __init__(self, path):
        self.path = path
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = list(self.elf.get_section_by_name(".symtab").iter_symbols())
        self.relas = {}
        for s in self.elf.iter_sections():
            if s["sh_type"] == "SHT_RELA":
                self.relas.setdefault(s["sh_info"], []).extend(s.iter_relocations())
        eh = [i for i, s in enumerate(self.elf.iter_sections()) if s.name == ".eh_frame"]
        self.eh_index = eh[0] if eh else None
        self.eh = self.elf.get_section(self.eh_index).data() if eh else b""
        self.fdes = {}
        eh_rel = {r["r_offset"]: r for r in self.relas.get(self.eh_index, [])}
        at = 0
        while at < len(self.eh):
            length = struct.unpack_from("<I", self.eh, at)[0]
            if length == 0:
                break
            cie_ptr = struct.unpack_from("<I", self.eh, at + 4)[0]
            if cie_ptr:
                pc = eh_rel.get(at + 8)
                n, pos = uleb(self.eh, at + 16)
                lsda = eh_rel.get(pos) if n else None
                if pc is not None:
                    sym = self.syms[pc["r_info_sym"]]
                    self.fdes[(sym["st_shndx"], sym["st_value"] + pc["r_addend"])] = (at, at + 4 - cie_ptr, lsda)
            at += 4 + length

    def functions(self):
        for s in self.syms:
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"] or not isinstance(s["st_shndx"], int):
                continue
            sec = self.elf.get_section(s["st_shndx"])
            body = sec.data()[s["st_value"]:s["st_value"] + s["st_size"]]
            fields = sorted(r["r_offset"] - s["st_value"] for r in self.relas.get(s["st_shndx"], [])
                            if 0 <= r["r_offset"] - s["st_value"] < s["st_size"])
            yield s, body, fields

    def record(self, s):
        got = self.fdes.get((s["st_shndx"], s["st_value"]))
        if got is None:
            return None
        at, cie_at, lsda = got
        out = dict(cie=cie_fields(self.eh, cie_at), fde_instructions=fde_instructions(self.eh, at), lsda=None)
        if lsda is not None:
            sym = self.syms[lsda["r_info_sym"]]
            sec = self.elf.get_section(sym["st_shndx"])
            out["lsda"] = call_sites(sec.data(), sym["st_value"] + lsda["r_addend"], s["st_size"])
        return out


def windows():
    by_size = {}
    for w in load_registry(ROOT)["windows"]:
        if w.get("target") == "node115" and w.get("component") == "bridge":
            by_size.setdefault(w["end"] - w["start"], []).append(w)
    return by_size


def compare(objdir, spec):
    node, by_size, rows, seen, prior = Node(), windows(), [], set(), bulk()
    for group in spec:
        for path in sorted((objdir / group["objdir"]).rglob("*.o")):
            if path.read_bytes()[:4] != b"ELF":
                continue
            obj = Obj(path)
            for s, body, fields in obj.functions():
                cands = [w for w in by_size.get(len(body), []) if w["id"] not in seen]
                if not cands:
                    continue
                mask = set()
                for f in fields:
                    mask.update(range(f, f + 4))
                have = None
                for w in sorted(cands, key=lambda w: w["start"]):
                    target = node.read(w["start"], len(body))
                    diff = sum(a != b for i, (a, b) in enumerate(zip(body, target)) if i not in mask)
                    if diff > KNOWN.get(hex(w["start"]), 0):
                        continue
                    have = have or obj.record(s)
                    if have is None:
                        break
                    seen.add(w["id"])
                    want = node.record(w["start"], len(body))
                    equal = {k: want[k] == have[k] for k in ("cie", "fde_instructions", "lsda")}
                    rows.append(dict(start=hex(w["start"]), size=len(body), window=w["id"], objdir=group["objdir"],
                                     re002_bulk=prior.get(w["start"]),
                                     symbol=s.name, body_bytes_differing_outside_relocations=diff, node=want,
                                     equal=equal, object={k: have[k] for k in equal if not equal[k]}))
    return sorted(rows, key=lambda r: int(r["start"], 16))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("objdir", nargs="?")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    spec = json.loads((HERE / "objects.json").read_text())
    path = HERE / "records.json"
    if a.objdir:
        rows = compare(Path(a.objdir), spec)
        live = dict(schema_version=1, issue=3917, target_sha256=SHA, records=rows)
        if a.write:
            path.write_text(json.dumps(live, indent=1, sort_keys=True) + "\n")
        if json.loads(path.read_text()) != live:
            raise ValueError("records.json differs from the objects")
    rec = json.loads(path.read_text())
    node = Node()
    registry = {w["id"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
    for r in rec["records"]:
        start = int(r["start"], 16)
        if node.record(start, r["size"]) != r["node"]:
            raise ValueError("%s: #115 record differs from records.json" % r["start"])
        w = registry.get(r["window"])
        if w is None or w["start"] != start or w["end"] != start + r["size"]:
            raise ValueError("%s: window %s not registered at this extent" % (r["start"], r["window"]))
        if all(r["equal"].values()) != (not r["object"]):
            raise ValueError("%s: equal flags and object fields disagree" % r["start"])
        lsda = r["node"]["lsda"]
        eq = " ".join("%s=%s" % kv for kv in r["equal"].items())
        print("%s %6d %-15s %s sites=%d %s" % (r["start"], r["size"], r["objdir"], eq, len(lsda["call_sites"]) if lsda else 0, r["window"]))
    good = sum(all(r["equal"].values()) for r in rec["records"])
    print("%d/%d records equal in CIE, CFA instructions and exception call sites" % (good, len(rec["records"])))
    new = [r for r in rec["records"] if r["re002_bulk"] is None]
    print("%d/%d records equal among windows the RE-002 bulk comparison does not report (%d bytes)" % (
        sum(all(r["equal"].values()) for r in new), len(new), sum(r["size"] for r in new)))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as e:
        print("ue: %s" % e, file=sys.stderr)
        sys.exit(1)
