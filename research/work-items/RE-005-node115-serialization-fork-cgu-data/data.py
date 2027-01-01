"""RE-005 #3929: data sections of the dedicated bincode-fork CGU as node #115 data windows.

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
(parsed, never executed).

  data.py           rebuild the window bytes from the committed compiler facts and require the committed outputs
  data.py --write   write windows.json and data.bin

The compiled sections come from facts.json of RE-005-node115-bincode-fork-cgu-reloc-placements
(rustc 1.95.0 object files reduced by its rebuild.py). Section addresses are found by the Placer of
that packet. Window bytes are taken from the compiler facts, never from the target, except the 18
jump-table cells: function VA + compiled label offset - table VA, with the function VA of the matched
DecodeError Debug body in #115. Every .data.rel.ro pointer slot is zero in the compiled section and in
the file; its R_X86_64_RELATIVE addend is recorded from #115 .rela.dyn after the Placer checked that it
names the matched function or an equal string.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CGU_PACKET = HERE.parent / "RE-005-node115-bincode-fork-cgu-reloc-placements"
REBUILD = runpy.run_path(str(CGU_PACKET / "rebuild.py"))
IO_ERROR_DEBUG_VTABLE = 0x64032C8


def sha(b):
    return hashlib.sha256(b).hexdigest()


def need(ok, what):
    if not ok:
        raise SystemExit("FAIL " + what)


def strip_names(r):
    return dict((k, v) for k, v in r.items() if k != "names")


def registered_labels(va):
    """Labels of registered node115 code windows that start at va."""
    out = []
    for f in sorted((ROOT / "research/byte-windows").glob("*.json")):
        for w in json.loads(f.read_text()).get("windows", []):
            if w.get("target") == "node115" and w.get("start") == va:
                out.append(w.get("label", ""))
    return " ".join(out)


def cells(home, labels, va):
    return b"".join((home + x - va).to_bytes(4, "little", signed=True) for x in labels)


def sections(placer, facts):
    """(va, section, compiled bytes, relocations, provenance) for every compiled data section."""
    out = []
    table = facts["rodata"][0]
    home = placer.function_va(table["owner"])
    for va, s in zip(placer.rodata, facts["rodata"]):
        if "labels" in s:
            raw = cells(home, s["labels"], va)
            prov = "jump table of %s at %#x: cells = function VA + compiled label - table VA" % (s["owner"], home)
        else:
            raw = bytes.fromhex(s["content"])
            prov = "compiled .rodata section content"
        out.append((va, ".rodata", raw, [], prov))
    for va, t in zip(placer.relro, facts["relro"]):
        raw = bytes.fromhex(t["content"])
        relocs = []
        for p in t["pointers"]:
            at = p["offset"]
            need(raw[at:at + 8] == bytes(8), "compiled pointer slot is zero")
            addend = placer.im.relative[va + at]
            if "external" in p:
                need(p["external"] in registered_labels(addend), "external slot names the registered window")
                name = p["external"]
            else:
                name = p["function"] if "function" in p else bytes.fromhex(p["text"]).decode()
            relocs.append(dict(offset=at, width=8, kind=8, addend=addend, names=name))
        out.append((va, ".data.rel.ro", raw, relocs, "compiled .data.rel.ro section content"))
    return sorted(out, key=lambda x: x[0])


def windows(image, secs):
    """Merge sections that touch into windows; the io::Error Debug vtable stays alone (rust-std)."""
    groups = []
    for s in secs:
        va = s[0]
        alone = va == IO_ERROR_DEBUG_VTABLE
        g = groups[-1] if groups else None
        if g and not alone and not g["alone"] and g["section"] == s[1] and g["end"] == va:
            g["parts"].append(s)
            g["end"] = va + len(s[2])
        else:
            groups.append(dict(section=s[1], start=va, end=va + len(s[2]), parts=[s], alone=alone))
    rows, blob = [], bytearray()
    for g in groups:
        body, relocs, parts = bytearray(), [], []
        for va, sec, raw, rel, prov in g["parts"]:
            base = va - g["start"]
            relocs += [dict(r, offset=r["offset"] + base) for r in rel]
            parts.append(dict(start=hex(va), size=len(raw), provenance=prov, sha256=sha(raw)))
            body += raw
        o = image.off(g["start"], g["section"])
        target = image.data[o:o + len(body)]
        need(bytes(body) == target, "window %#x equals the target" % g["start"])
        rows.append(dict(start=hex(g["start"]), end=hex(g["end"]), size=len(body), section=g["section"],
                         dependency="rust-std" if g["alone"] else None, source_offset=len(blob),
                         sha256=sha(bytes(body)), raw_equal=True, sections=parts,
                         relocations=[strip_names(r) for r in relocs],
                         pointees=[dict(offset=r["offset"], addend=hex(r["addend"]), names=r["names"]) for r in relocs]))
        blob += body
    return rows, bytes(blob)


def controls(image, rows, blob):
    """Every window must fail when moved by one or eight bytes, or with any one bit changed."""
    n = dict(shift1=0, shift8=0, bit_flips=0)
    for r in rows:
        body = blob[r["source_offset"]:r["source_offset"] + r["size"]]
        start = int(r["start"], 16)
        for key, d in (("shift1", 1), ("shift8", 8)):
            for s in (start - d, start + d):
                o = image.off(s, r["section"])
                need(image.data[o:o + len(body)] != body, "%s also matches at %#x" % (r["start"], s))
                n[key] += 1
        o = image.off(start, r["section"])
        for i in range(r["size"]):
            bad = bytearray(body)
            bad[i] ^= 1
            need(image.data[o:o + len(body)] != bytes(bad), "bit flip accepted")
            n["bit_flips"] += 1
    return n


def main():
    facts = json.loads((CGU_PACKET / "facts.json").read_bytes())
    bodies = (CGU_PACKET / "source-code.bin").read_bytes()
    raw = (ROOT / REBUILD["TARGET"]).read_bytes()
    need(sha(raw) == REBUILD["SHA256"], "target digest")
    image = REBUILD["Image"](raw)
    placer = REBUILD["Placer"](image, facts, bodies)
    secs = sections(placer, facts)
    rows, blob = windows(image, secs)
    report = dict(target=dict(path=REBUILD["TARGET"], sha256=REBUILD["SHA256"]),
                  facts=dict(path="research/work-items/RE-005-node115-bincode-fork-cgu-reloc-placements/facts.json",
                             sha256=sha((CGU_PACKET / "facts.json").read_bytes())),
                  placer_notes=placer.notes,
                  summary=dict(sections=len(secs), windows=len(rows), bytes=len(blob),
                               relocations=sum(len(r["relocations"]) for r in rows),
                               rodata_bytes=sum(r["size"] for r in rows if r["section"] == ".rodata"),
                               relro_bytes=sum(r["size"] for r in rows if r["section"] == ".data.rel.ro")),
                  controls=controls(image, rows, blob), windows=rows)
    text = json.dumps(report, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        (HERE / "windows.json").write_text(text)
        (HERE / "data.bin").write_bytes(blob)
    need((HERE / "windows.json").read_text() == text, "windows.json differs from committed output")
    need((HERE / "data.bin").read_bytes() == blob, "data.bin differs from committed output")
    print("PASS", json.dumps(report["summary"], sort_keys=True))
    print("controls rejected", json.dumps(report["controls"], sort_keys=True))
    for r in rows:
        print(r["start"], r["end"], r["size"], r["section"], r["dependency"] or "serialization",
              len(r["sections"]), "sections", len(r["relocations"]), "relative slots")


if __name__ == "__main__":
    main()
