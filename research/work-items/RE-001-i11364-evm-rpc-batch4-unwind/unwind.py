"""MIT. Compare node 115 unwind metadata (FDE, CIE, LSDA) of the batch-4 evm-rpc functions with a rebuild.

Usage: python3 unwind.py [--write] [--build DIR]
  Without --build it runs ../RE-011-i3922-evm-rpc-batch4-objects/build.sh into a new temporary
  directory under TMPDIR. With --build it reuses a directory that build.sh made. Never executes ELFs.

For every record of the batch-4 object capture (a compiled function placed on a registered
window) it finds the function section in the post-LTO object, its FDE and CIE in .eh_frame and
its LSDA section, and the target FDE, CIE and LSDA through .eh_frame of the pinned binary.
Masks: FDE CIE pointer (4,4), initial location (8,4) and, when the CIE has L, the LSDA pointer;
CIE personality pointer when the CIE has P. LSDAs are compared raw over the object section length.
"""
import argparse, hashlib, io, json, os, runpy, struct, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections, uleb, sleb  # noqa: E402

CAPTURE = HERE.parent / "RE-011-i3922-evm-rpc-batch4-objects"
DECODER = HERE.parent / "RE-002-node115-elf-relro-lsda/census.py"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def masked(a, b, masks):
    require(all(0 <= o and 0 <= n and o + n <= min(len(a), len(b)) for o, n in masks), "mask outside record")
    ma, mb = bytearray(a), bytearray(b)
    for o, n in masks:
        ma[o:o + n] = bytes(n)
        mb[o:o + n] = bytes(n)
    return dict(raw_equal=a == b, normalized_equal=len(a) == len(b) and ma == mb,
                differing=[i for i in range(max(len(a), len(b))) if a[i:i + 1] != b[i:i + 1]],
                masks=[list(m) for m in masks])


def record(blob, off):
    n, = struct.unpack_from("<I", blob, off)
    require(4 <= n < 0xffffffff and off + 4 + n <= len(blob), "record extent")
    return blob[off:off + 4 + n]


def cie_fields(raw):
    """Parse a version-1 CIE: augmentation, alignments and the offset of the personality pointer."""
    require(raw[8] == 1, "CIE version 1")
    end = raw.index(0, 9)
    aug = raw[9:end].decode()
    ca, p = uleb(raw, end + 1, len(raw))
    da, p = sleb(raw, p, len(raw))
    ra = raw[p]
    p += 1
    personality = None
    if aug.startswith("z"):
        n, p = uleb(raw, p, len(raw))
        q = p
        for c in aug[1:]:
            if c == "P":
                require(raw[q] == 0x9b, "personality encoding")
                personality = q + 1
                q += 5
            elif c in "LR":
                require(raw[q] in (0x1b, 0x03), "pointer encoding")
                q += 1
            else:
                raise ValueError("augmentation " + aug)
        require(q == p + n, "augmentation length")
        p = q
    return dict(augmentation=aug, code_alignment=ca, data_alignment=da, return_register=ra,
                personality_field=personality, instructions=raw[p:].hex())


def fde_masks(raw, cie):
    """Masks for the CIE pointer, initial location and (with L) the LSDA pointer."""
    masks = [(4, 4), (8, 4)]
    if "z" in cie["augmentation"]:
        n, p = uleb(raw, 16, len(raw))
        if "L" in cie["augmentation"]:
            require(n == 4, "LSDA pointer width")
            masks.append((p, 4))
    return masks


def object_frames(elf):
    """FDEs of a relocatable object keyed by the section index of their function."""
    ei = next(i for i, s in enumerate(elf.iter_sections()) if s.name == ".eh_frame")
    eh = elf.get_section(ei).data()
    rel = relocations(elf, ei)
    frames, pos = dict(), 0
    while pos < len(eh):
        raw = record(eh, pos)
        cid, = struct.unpack_from("<I", raw, 4)
        if raw[:4] != bytes(4) and cid:
            r = rel[pos + 8]
            require(r["type"] == 2 and r["value"] + r["addend"] == 0, "FDE initial relocation")
            frames[r["section"]] = (pos, raw, record(eh, pos + 4 - cid), rel)
        pos += len(raw)
    return frames


def relocations(elf, idx):
    out = dict()
    for sec in elf.iter_sections():
        if sec["sh_type"] != "SHT_RELA" or sec["sh_info"] != idx:
            continue
        symtab = elf.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            s = symtab.get_symbol(r["r_info_sym"])
            out[r["r_offset"]] = dict(type=r["r_info_type"], addend=r["r_addend"], symbol=s.name,
                                      section=s["st_shndx"], value=s["st_value"])
    return out


class Node:
    def __init__(self):
        self.d = TARGET.read_bytes()
        require(digest(self.d) == SHA, "target digest")
        self.secs = [s for s in sections(self.d) if s["type"] != 8 and s["address"]]
        self.cies, fdes = eh_frame_records(self.d)
        self.by_start = dict((f["start"], f) for f in fdes)

    def read(self, va, n):
        hit = [s for s in self.secs if s["address"] <= va and va + n <= s["address"] + s["size"]]
        require(len(hit) == 1, "unique VA binding")
        s = hit[0]
        return self.d[s["offset"] + va - s["address"]:][:n]

    def record(self, va):
        n, = struct.unpack("<I", self.read(va, 4))
        return self.read(va, n + 4)


def lsda_bytes(elf, frames_rel, pos, mask, decode):
    """Object LSDA bytes named by the FDE LSDA relocation, with their own relocation count."""
    r = frames_rel[pos + mask[0]]
    require(r["type"] == 2, "LSDA relocation type")
    sec = elf.get_section(r["section"])
    data = sec.data()
    off = r["value"] + r["addend"]
    end = decode(data, off, len(data))[0]
    if off == 0 and end <= len(data) and not data[end:].strip(bytes(1)):
        end = len(data)
    inner = [o for o in relocations(elf, r["section"]) if off <= o < end]
    return data[off:end], sec.name, inner


def compare_one(node, elf, frames, symtab, name, start, end, decode):
    syms = [s for s in symtab.iter_symbols() if s.name == name]
    require(len(syms) == 1, "one symbol " + name[:60])
    s = syms[0]
    require(s["st_value"] == 0 and s["st_size"] == end - start, "function section extent")
    idx = s["st_shndx"]
    pos, of, oc, rel = frames[idx]
    f = node.by_start[start]
    require(f["end"] == end, "target FDE range")
    tf, tc = node.record(f["fde"]), node.record(f["cie"])
    cf, tcf = cie_fields(oc), cie_fields(tc)
    require(cf["augmentation"] == tcf["augmentation"], "CIE augmentation")
    fm = fde_masks(of, cf)
    cm = [(cf["personality_field"], 4)] if cf["personality_field"] else []
    row = dict(start=hex(start), end=hex(end), symbol=name, fde_va=hex(f["fde"]), cie_va=hex(f["cie"]),
               augmentation=cf["augmentation"], fde=masked(tf, of, fm), cie=masked(tc, oc, cm))
    has_lsda = len(fm) == 3 and struct.unpack_from("<i", tf, fm[2][0])[0] != 0
    row["lsda"] = None
    if has_lsda:
        ol, secname, inner = lsda_bytes(elf, rel, pos, fm[2], decode)
        tl = node.read(f["lsda"], len(ol))
        row["lsda"] = dict(va=hex(f["lsda"]), size=len(ol), section=secname,
                           relocations=len(inner), target_sha256=digest(tl), rebuilt_sha256=digest(ol),
                           raw_equal=tl == ol)
    return row


def controls(rows_raw):
    """A one-byte change of each compared rebuilt record must be detected."""
    out = []
    for label, a, b, masks in rows_raw:
        bad = bytearray(b)
        i = next(i for i in range(len(b) - 1, -1, -1) if not any(o <= i < o + n for o, n in masks))
        bad[i] ^= 1
        out.append((label, masked(a, bytes(bad), masks)["normalized_equal"] is False))
        out.append((label + " truncated", masked(a, b[:-1], masks)["normalized_equal"] is False))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--build")
    args = ap.parse_args()
    decode = runpy.run_path(str(DECODER))["decode"]
    node = Node()
    objs = json.loads((CAPTURE / "objects.json").read_text())
    recs = json.loads((CAPTURE / "records.json").read_text())["records"]
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        build = Path(args.build) if args.build else Path(tmp) / "b"
        if not args.build:
            subprocess.run(["sh", str(CAPTURE / "build.sh"), str(build)], cwd=ROOT, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        obj, = build.glob("src/modelbin.model*.rcgu.o")
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        frames = object_frames(elf)
        symtab = elf.get_section_by_name(".symtab")
        rows, ctl = [], []
        for r in recs:
            name = next(o["name"] for o in objs if o["code"] and o["offset"] == r["source_offset"])
            row = compare_one(node, elf, frames, symtab, name, r["start"], r["end"], decode)
            rows.append(row)
        sample = rows[0]
        idx = [s for s in symtab.iter_symbols() if s.name == sample["symbol"]][0]["st_shndx"]
        pos, of, oc, rel = frames[idx]
        tf = node.record(int(sample["fde_va"], 16))
        tc = node.record(int(sample["cie_va"], 16))
        cf = cie_fields(oc)
        ctl = controls([("FDE", tf, of, fde_masks(of, cf)),
                        ("CIE", tc, oc, [(cf["personality_field"], 4)] if cf["personality_field"] else [])])
    fde_ok = sum(r["fde"]["normalized_equal"] for r in rows)
    cie_ok = sum(r["cie"]["normalized_equal"] for r in rows)
    lsdas = [r["lsda"] for r in rows if r["lsda"]]
    print("functions", len(rows), "FDE equal after masks", fde_ok, "raw", sum(r["fde"]["raw_equal"] for r in rows))
    print("CIE equal after masks", cie_ok, "distinct target CIEs", len(set(r["cie_va"] for r in rows)))
    print("LSDAs", len(lsdas), "raw equal", sum(l["raw_equal"] for l in lsdas),
          "bytes", sum(l["size"] for l in lsdas), "with relocations", sum(1 for l in lsdas if l["relocations"]))
    for r in rows:
        bad = [k for k in ("fde", "cie") if not r[k]["normalized_equal"]]
        if r["lsda"] and not r["lsda"]["raw_equal"]:
            bad.append("lsda")
        if bad:
            print("differs", r["start"], bad)
    for label, ok in ctl:
        print("control:", label, "rejected" if ok else "ACCEPTED")
    out = HERE / "measurements.json"
    text = json.dumps(dict(target_sha256=SHA, functions=rows), indent=1) + "\n"
    if args.write:
        out.write_text(text)
    require(out.read_text() == text, "measurements.json is not reproduced")
    print("measurements.json reproduced")


if __name__ == "__main__":
    main()
