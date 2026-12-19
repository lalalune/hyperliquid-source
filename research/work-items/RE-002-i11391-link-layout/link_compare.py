#!/usr/bin/env python3
"""Compare the link-level layout of node #115 with rust-lld links of the requests probe.

    link_compare.py [BUILD_ROOT [BUILD_ROOT2]] [--write]

BUILD_ROOT (default work/i11391-link) is produced by link_build.sh; a second, independent
build root must give the identical comparison. Reads ELF headers only;
nothing is executed. Writes or checks link-layout.json.
"""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OUT = HERE / "link-layout.json"
CANDIDATES = {
    "cargo-strip-none": "none/release/requests",
    "cargo-strip-symbols": "symbols/release/requests",
    "post-gnu-strip": "post/gnu-strip",
    "post-llvm-strip": "post/llvm-strip",
    "post-rust-objcopy": "post/rust-objcopy",
}
PT = {1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 7: "TLS",
      0x6474E550: "GNU_EH_FRAME", 0x6474E551: "GNU_STACK", 0x6474E552: "GNU_RELRO", 0x6474E553: "GNU_PROPERTY"}
DT = {1: "NEEDED", 3: "PLTGOT", 4: "HASH", 5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT",
      10: "STRSZ", 11: "SYMENT", 12: "INIT", 13: "FINI", 15: "RPATH", 20: "PLTREL", 21: "DEBUG", 23: "JMPREL",
      24: "BIND_NOW", 25: "INIT_ARRAY", 26: "FINI_ARRAY", 27: "INIT_ARRAYSZ", 28: "FINI_ARRAYSZ", 29: "RUNPATH",
      30: "FLAGS", 2: "PLTRELSZ", 35: "RELRSZ", 36: "RELR", 37: "RELRENT", 0x6FFFFEF5: "GNU_HASH",
      0x6FFFFFF0: "VERSYM", 0x6FFFFFF9: "RELACOUNT", 0x6FFFFFFB: "FLAGS_1", 0x6FFFFFFE: "VERNEED",
      0x6FFFFFFF: "VERNEEDNUM", 0x6FFFFFFC: "VERDEF", 0x6FFFFFFD: "VERDEFNUM"}


def require(ok, msg):
    if not ok:
        raise SystemExit("FAILED: " + msg)


def layout(data):
    require(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, "ELF64 LE")
    e_type, _, _, entry, phoff, shoff, _, _, phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(
        "<HHIQQQIHHHHHH", data, 16)
    shs = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    stro = shs[shstrndx][4]

    def name(off):
        return data[stro + off:data.index(b"\x00", stro + off)].decode()
    secs = [dict(name=name(s[0]), type=s[1], flags=s[2], addr=s[3], off=s[4], size=s[5], link=s[6], info=s[7],
                 align=s[8], entsize=s[9]) for s in shs]
    phs = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum)]
    segs = []
    for p_type, p_flags, p_off, p_va, _, p_filesz, p_memsz, p_align in phs:
        inside = [s["name"] for s in secs[1:] if s["flags"] & 2 and (
            p_va <= s["addr"] < p_va + p_memsz or (s["size"] == 0 and p_va <= s["addr"] <= p_va + p_memsz and p_memsz))]
        segs.append(dict(type=PT.get(p_type, hex(p_type)), flags="".join(c for c, b in (("R", 4), ("W", 2), ("E", 1))
                                                                         if p_flags & b), align=p_align,
                         sections=inside if p_type in (1, 2, 4, 7, 0x6474E550, 0x6474E552) else []))
    dyn = next(s for s in secs if s["type"] == 6)
    tags, values = [], {}
    for pos in range(dyn["off"], dyn["off"] + dyn["size"], 16):
        tag, val = struct.unpack_from("<qQ", data, pos)
        tags.append(DT.get(tag, hex(tag)))
        values.setdefault(DT.get(tag, hex(tag)), val)
        if tag == 0:
            break
    tag_seq = [t for i, t in enumerate(tags) if not (t == "NEEDED" and i and tags[i - 1] == "NEEDED")]
    note = next(s for s in secs if s["name"] == ".note.gnu.build-id")
    namesz, descsz, ntype = struct.unpack_from("<III", data, note["off"])
    comment = next((s for s in secs if s["name"] == ".comment"), None)
    shstr = secs[shstrndx]
    last_alloc_file_end = max(s["off"] + s["size"] for s in secs if s["flags"] & 2 and s["type"] != 8)
    return {
        "e_type": e_type,
        "section_names": [s["name"] for s in secs[1:]],
        "alloc_section_order": [s["name"] for s in secs[1:] if s["flags"] & 2],  # header order
        "section_attrs": {s["name"]: [s["type"], s["flags"], s["entsize"]] for s in secs[1:]},
        "section_align": {s["name"]: s["align"] for s in secs[1:]},
        "segments": [[g["type"], g["flags"]] for g in segs],
        "segment_sections": [g["sections"] for g in segs],
        "segment_section_sets": [sorted(g["sections"]) for g in segs],
        "relro_covers": next(g["sections"] for g in segs if g["type"] == "GNU_RELRO"),
        "gnu_stack_flags": next(g["flags"] for g in segs if g["type"] == "GNU_STACK"),
        "dynamic_tag_sequence": tag_seq,
        "dt_flags": values.get("FLAGS"),
        "dt_flags_1": values.get("FLAGS_1"),
        "hash_style": sorted(t for t in ("HASH", "GNU_HASH") if t in values),
        "relr": "RELR" in values,
        "build_id": {"namesz": namesz, "descsz": descsz, "type": ntype},
        "comment": comment and [c.decode() for c in data[comment["off"]:comment["off"] + comment["size"]].split(b"\x00")
                                if c],
        "has_symtab": any(s["type"] == 2 for s in secs),
        "has_debug": any(s["name"].startswith(".debug") for s in secs),
        "shstrtab_sha256": sha256(data[shstr["off"]:shstr["off"] + shstr["size"]]).hexdigest(),
        "shstrtab_names_sorted": sorted(n.decode() for n in data[shstr["off"]:shstr["off"] + shstr["size"]].split(b"\x00") if n),
        "tail": {
            "comment_off_minus_last_alloc_end": comment and comment["off"] - last_alloc_file_end,
            "shstrtab_is_last_section": shstrndx == shnum - 1,
            "shstrtab_off_minus_comment_end": comment and shstr["off"] - (comment["off"] + comment["size"]),
            "shoff_is_shstrtab_end_aligned_8": shoff == (shstr["off"] + shstr["size"] + 7) & ~7,
            "bytes_after_section_headers": len(data) - (shoff + shnum * shentsize),
        },
    }


FIELDS = ("e_type", "section_names", "alloc_section_order", "section_attrs", "section_align", "segments", "segment_sections",
          "segment_section_sets",
          "relro_covers", "gnu_stack_flags", "dynamic_tag_sequence", "dt_flags", "dt_flags_1", "hash_style", "relr",
          "build_id", "comment", "has_symtab", "has_debug", "shstrtab_sha256", "shstrtab_names_sorted", "tail")


def diff(node, cand):
    out = {}
    for f in FIELDS:
        if node[f] == cand[f]:
            out[f] = "equal"
        elif f in ("section_attrs", "section_align"):
            out[f] = {k: [node[f].get(k), cand[f].get(k)] for k in sorted(set(node[f]) | set(cand[f]))
                      if node[f].get(k) != cand[f].get(k)}
        else:
            out[f] = cand[f]
    return out


def main(argv):
    roots = [Path(a) for a in argv if not a.startswith("--")] or [ROOT / "work/i11391-link"]
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha256(data).hexdigest() == NODE, "target digest")
    node = layout(data)
    # Control: a one-byte change to the node's .shstrtab must change its digest field.
    bad = bytearray(data)
    shoff, = struct.unpack_from("<Q", data, 40)
    shstrndx, = struct.unpack_from("<H", data, 62)
    bad[struct.unpack_from("<Q", data, shoff + shstrndx * 64 + 24)[0] + 1] ^= 1
    require(layout(bytes(bad))["shstrtab_sha256"] != node["shstrtab_sha256"], "shstrtab control")
    # Control: setting the node's .init_array sh_entsize to 8 (what GNU strip writes) must be seen.
    bad = bytearray(data)
    index = layout(data)["section_names"].index(".init_array") + 1
    struct.pack_into("<Q", bad, shoff + index * 64 + 56, 8)
    require(diff(node, layout(bytes(bad)))["section_attrs"] != "equal", ".init_array entsize control")

    def candidates(root):
        out = {}
        for key, rel in CANDIDATES.items():
            d = diff(node, layout((root / rel).read_bytes()))
            out[key] = {"differs_from_node": {f: v for f, v in d.items() if v != "equal"},
                        "equal_fields": [f for f, v in d.items() if v == "equal"]}
        return out
    result = {"target_sha256": NODE, "node": node, "candidates": candidates(roots[0])}
    for other in roots[1:]:
        require(candidates(other) == result["candidates"], f"{other} differs from {roots[0]}")
        print("second build root gives the identical comparison")
    text = json.dumps(result, indent=1) + "\n"
    if "--write" in argv:
        OUT.write_text(text)
    else:
        require(OUT.read_text() == text, "link-layout.json differs from re-derived comparison")
    for key, c in result["candidates"].items():
        print(key, "equal:", len(c["equal_fields"]), "differs:", sorted(c["differs_from_node"]))
    print("link-layout OK")


if __name__ == "__main__":
    main(sys.argv[1:])
