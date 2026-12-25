"""Whole-file comparison of independently rebuilt release probes before and after stripping."""
from copy import deepcopy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import numpy as np

from bracket import Image, digest, order, require
from extract import extract
from mutate import BASE, DB, ROOT, MODES, SITES, points, variant


def expected():
    files = {f: (ROOT/f).read_text() for f in (BASE, DB)}
    return {mode: variant(files, mode) for mode in ["natural", *MODES, "repeat"]}


def section(img, name):
    s = img.secs[name]
    return img.data[s["offset"]:s["offset"]+s["size"]]


def stripped(path):
    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        dest = Path(work)/"stripped"
        subprocess.run(["objcopy", "--strip-all", str(path), str(dest)], check=True)
        return dest.read_bytes()


def symbols(base, current):
    old_table, new_table = [section(img, ".symtab") for img in (base, current)]
    a, b = [section(img, ".strtab") for img in (base, current)]
    old_names, new_names = [img._symtab(".symtab", ".strtab") for img in (base, current)]
    changed = []
    for i, (x, y) in enumerate(zip(old_names, new_names, strict=True)):
        require(old_table[i*24+4:i*24+24] == new_table[i*24+4:i*24+24], "symbol metadata")
        if x != y:
            changed.append([i, x[0], y[0]])
    if changed:
        (old, new), = {(x.rsplit(".llvm.", 1)[1], y.rsplit(".llvm.", 1)[1])
                       for _, x, y in changed}
        require(a.replace((".llvm."+old).encode(), (".llvm."+new).encode()) == b,
                "additional string table differences")
    else:
        require(a == b and old_table == new_table, "unexplained symbol change")
    return dict(size=len(current.data), symtab=digest(new_table), strtab=digest(b),
                strings=len(b), changed=changed)


def row(path, base, natural, sources):
    link = extract(path)
    raw = Image(path.read_bytes())
    require(digest(raw.data) == link["image_sha256"], "probe changed between reads")
    metadata = symbols(base, raw)
    image = Image(stripped(path))
    require(".symtab" not in image.secs and ".strtab" not in image.secs, "remaining static symbols")
    for name, s in image.secs.items():
        if name and s["address"] and s["type"] != 8:
            require(section(image, name) == section(raw, name), "strip changed mapped section")
    require(len(image.data) == len(natural), "changed length")
    note = image.secs[".note.gnu.build-id"]
    start = note["offset"]
    header = image.data[start:start+16]
    name, n, kind = struct.unpack("<III", header[:12])
    require((name, kind, header[12:]) == (4, 3, b"GNU\0") and 16+n == note["size"],
            "GNU ID note structure")
    erased = bytearray(image.data)
    erased[start+16:start+16+n] = bytes(n)
    positions = {}
    text = {}
    for k, caller in link["callers"].items():
        a = int(caller["address"], 16)
        text[k] = image.body(a, caller["size"]).hex()
        for f in caller["fields"]:
            addr = int(f["address"], 16)
            at = image._offset(".data.rel.ro", addr) + 16
            erased[at:at+8] = bytes(8)
            positions[hex(addr)] = at
    spans = {}
    for section_name in (".text", ".rodata", ".eh_frame_hdr", ".eh_frame",
                    ".gcc_except_table", ".rela.dyn", ".dynsym"):
        s = image.secs[section_name]
        spans[section_name] = [s["size"], digest(image.data[s["offset"]:s["offset"]+s["size"]])]
    ix = np.flatnonzero(np.frombuffer(natural, dtype="u1") != np.frombuffer(image.data, dtype="u1"))
    require(len(ix) <= 1024, "unexpected bulk differences")
    return dict(link=link, metadata=metadata, stripped=digest(image.data), size=len(erased), sites=positions, callers=text, sections=spans,
                build_id=[start+16, image.data[start+16:start+16+n].hex()],
                sources={k: digest(v.encode()) for k, v in sources.items()},
                changes=[[int(x), natural[x], image.data[x]] for x in ix], erased=digest(erased))


def verify(rows):
    files = expected()
    require(list(rows) == list(files), "unexpected probe set")
    ref = rows["natural"]
    orig = points(files["natural"])
    links = ref["link"]["callers"]
    order(ref["link"])
    by_addr, bases = {}, {}
    for caller in links.values():
        for f in caller["fields"]:
            site, = [k for k, v in orig.items() if [SITES[k][0], *v] == f["location"]]
            addr = f["address"]
            require(by_addr.setdefault(addr, site) == site, "merged distinct calls")
            bases[site] = ref["sites"][addr]
    require(len(set(bases.values())) == len(by_addr) == 4, "four Rust sites")
    require(set(ref["sites"]) == set(by_addr), "unknown source record")
    shifts = set()
    for mode, data in rows.items():
        require(data["sources"] == {k: digest(v.encode()) for k, v in files[mode].items()}, "source hashes")
        for key in ("size", "callers", "sites", "sections", "erased"):
            require(ref[key] == data[key], f"{mode} changed {key}")
        ptrs = points(files[mode])
        sites = deepcopy(links)
        for caller in sites.values():
            for f in caller["fields"]:
                f["location"][1:] = ptrs[by_addr[f["address"]]]
        require(sites == data["link"]["callers"], f"{mode} source/ELF span disagreement")
        a0, a1 = ref["build_id"], data["build_id"]
        require(a0[0] == a1[0], "moved build ID")
        diff = [[a0[0]+i, x, y] for i, (x, y) in enumerate(zip(
            bytes.fromhex(a0[1]), bytes.fromhex(a1[1]), strict=True)) if x != y]
        changes = [(k, d, x, y) for k in SITES for d, (x, y) in enumerate(zip(orig[k], ptrs[k])) if x != y]
        if mode in MODES:
            names = data["metadata"]["changed"]
            require(len(names) == len({t[0] for t in names}) == 6 and
                    all(x.rsplit(".llvm.", 1)[0] == y.rsplit(".llvm.", 1)[0]
                    for _,x,y in names), "unexpected symbol renames")
            (old, new), = {(x.rsplit(".llvm.",1)[1], y.rsplit(".llvm.",1)[1]) for _,x,y in names}
            require(old.isdecimal() and new.isdecimal() and old != new and
                    data["metadata"]["strings"] == ref["metadata"]["strings"] + 6*(len(new)-len(old)),
                    "LLVM name suffix collision")
            (k, d, x, y), = changes
            require(mode == k + ("-column" if d else "-line") and abs(x-y) == 1 and max(x,y) < 256,
                    "one-byte perturbation")
            shifts.add((k,d))
            diff.append([bases[k]+4*d, x, y])
        else:
            require(not changes and ref == data, "unrepeated baseline")
        require(data["changes"] == sorted(diff), f"{mode} extra/missing byte outside coordinate or build ID")
    require(len(shifts) == 8, "each coordinate once")
    return dict(natural_size=ref["size"], text_size=ref["sections"][".text"][0],
                natural=ref["link"]["image_sha256"], masked=ref["erased"],
                differing_positions=sorted([bases[k]+4*d for k,d in shifts]),
                total_byte_differences={m: len(r["changes"]) for m,r in rows.items()})


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    first = folder / "natural.elf"
    raw = Image(first.read_bytes())
    baseline = stripped(first)
    matrix = {k: row(folder / (k + ".elf"), raw, baseline, v) for k, v in expected().items()}
    print(json.dumps(matrix, indent=2), flush=True)
    print(verify(matrix), file=sys.stderr)
