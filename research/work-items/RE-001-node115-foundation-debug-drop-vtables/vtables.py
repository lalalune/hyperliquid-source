"""RE-001 3906: dyn Debug vtables with drop glue that foundation code references, compared with rebuilt ones.

The captured binary is read as data and never run. ours.elf is the linked release build of the crate in
crate/ (rustc 1.95.0, ThinLTO, 16 codegen units, v0 mangling); it is read as data too.
A node vtable is the 32 bytes [drop_in_place, size, align, Debug::fmt] that Result::unwrap / expect pass to
unwrap_failed. It pairs with the rebuilt vtable of the same size and alignment when the size and align words
are equal, both slot words are zero-filled in both, the only dynamic relocations in the 32 bytes are
R_X86_64_RELATIVE at offsets 0 and 24, the +24 addend starts a registered code window whose label names Debug
(and not "unmatched"), and the +0 addend starts a registered code window. The method and drop identities rest
on those windows; the rebuild proves the header bytes and the relocation layout.
Default mode recomputes every row and checks records.json, vtables.bin and the data-window shard;
--write regenerates them and refreshes targets.tsv from the foundation data closure.
"""
import argparse
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-node115-fde-component-ownership"))
import ownership  

REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/data-windows/foundation-debug-drop-vtables.json"
CLOSURE = ROOT / "research/work-items/RE-001-node115-foundation-data-closure/refs.tsv"
R_RELATIVE = 8
CRATE = "foundation_debug_drop_vtables"
REBUILT = dict([
    ((8, 8), ("D8 ([u64; 1], Drop)", CRATE + r"NtB\d_2D8NtNt\w+5Debug3fmt$")),
    ((16, 8), ("D16 ([u64; 2], Drop)", CRATE + r"NtB\d_3D16NtNt\w+5Debug3fmt$")),
    ((24, 8), ("D24 ([u64; 3], Drop)", CRATE + r"NtB\d_3D24NtNt\w+5Debug3fmt$")),
    ((40, 8), ("D40 ([u64; 5], Drop)", CRATE + r"NtB\d_3D40NtNt\w+5Debug3fmt$")),
])
LABEL = "dyn core::fmt::Debug vtable (drop %s, size %d, align %d) whose method starts %s at %s (%s)"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def is_debug(label):
    return "unmatched" not in label.lower() and re.search(r"Debug", label) is not None


def ours():
    data = (HERE / "ours.elf").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    sections = [s for s in elf.iter_sections() if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]

    def read(va, n):
        s, = [s for s in sections if s["sh_addr"] <= va < s["sh_addr"] + s["sh_size"]]
        return data[s["sh_offset"] + va - s["sh_addr"]:s["sh_offset"] + va - s["sh_addr"] + n]
    dyn = dict((r["r_offset"], (r["r_info_type"], r["r_addend"])) for r in elf.get_section_by_name(".rela.dyn").iter_relocations())
    funcs = dict((f["st_value"], f.name) for f in elf.get_section_by_name(".symtab").iter_symbols() if f["st_info"]["type"] == "STT_FUNC")
    out = dict()
    for key, (name, pattern) in sorted(REBUILT.items()):
        hits = []
        for place, (kind, fn) in sorted(dyn.items()):
            if kind == R_RELATIVE and re.search(pattern, funcs.get(fn, "")):
                va = place - 24
                words = struct.unpack("<4Q", read(va, 32))
                slots = dict((p - va, dyn[p]) for p in range(va, va + 32) if p in dyn)
                drop = slots.get(0, (None, None))[1]
                if (words[1:3] == key and set(slots) == set([0, 24]) and slots[0][0] == R_RELATIVE
                        and "drop_in_place" in funcs.get(drop, "") and words[0] == 0 and words[3] == 0):
                    hits.append(dict(vtable=read(va, 32), va=va, method=funcs[fn], drop=funcs[drop], type=name))
        assert len(hits) == 1, (key, len(hits))
        out[key] = hits[0]
    return out


def windows():
    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress
    starts = dict()
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            starts.setdefault(w["start"], w)
    return starts


def covered():
    spans = []
    index = json.loads((ROOT / "research/data-windows.json").read_text(encoding="utf-8"))
    for f in [None] + index["shards"]:
        doc = index if f is None else json.loads((ROOT / f).read_text(encoding="utf-8"))
        if f is not None and ROOT / f == SHARD:
            continue
        spans += [(w["address"], w["address"] + w["size"]) for w in doc.get("data_windows", []) if w.get("target") == "node115"]
    return spans


def write_targets(img):
    starts, spans = windows(), covered()
    lines = ["vtable\tdrop\tdrop_window\tslot\tslot_window\tcomponent\tdependency\tslot_label"]
    for row in CLOSURE.read_text(encoding="utf-8").splitlines()[1:]:
        col = row.split("\t")
        mine = col[4].startswith("node115-fdc-debug-drop-vtable-")
        if not mine and (col[2] != "open" or col[3] != "pointer and word"):
            continue
        va = int(col[0], 16)
        drop, fn = img.relative.get(va), img.relative.get(va + 24)
        w, d = starts.get(fn), starts.get(drop)
        if w is None or d is None or any(lo < va + 32 and va < hi for lo, hi in spans):
            continue
        if is_debug(w.get("label", "")):
            lines.append("\t".join([col[0], hex(drop), d["id"], hex(fn), w["id"], w.get("component") or "",
                                    w.get("dependency") or "", w.get("label", "").replace("\t", " ")[:160]]))
    (HERE / "targets.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def build(img):
    def read(va, n):
        return img.data[img.offset(va):img.offset(va) + n]
    mine = ours()
    keys = sorted(mine)
    blob = b"".join(mine[k]["vtable"] for k in keys)
    rows, refused = [], []
    for line in (HERE / "targets.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        va_s, drop_s, dwin, slot_s, window, comp, dep, label = line.split("\t")
        va, drop, slot = int(va_s, 16), int(drop_s, 16), int(slot_s, 16)
        node = read(va, 32)
        words = struct.unpack("<4Q", node)
        dyn = dict((p - va, img.relative[p]) for p in range(va, va + 32) if p in img.relative)
        key = (words[1], words[2])
        why = None
        if dyn != dict([(0, drop), (24, slot)]):
            why = "dynamic relocations %s" % dyn
        elif words[0] != 0 or words[3] != 0:
            why = "words %s" % (words,)
        elif key not in mine:
            why = "no rebuilt vtable of size %d align %d" % key
        elif node[8:24] != mine[key]["vtable"][8:24]:
            why = "header differs"
        if why:
            refused.append((va_s, why))
            continue
        o = mine[key]
        rows.append(dict(
            address=va_s, component=comp, dependency=dep, drop_window=dwin, drop_target=drop_s, slot_window=window,
            slot_label=label, slot_target=slot_s, ours_type=o["type"], ours_method=o["method"], ours_drop=o["drop"],
            ours_vtable=hex(o["va"]), node_words=list(words),
            node_dynamic_relocations=dict((str(k), hex(v)) for k, v in dyn.items()),
            header_bytes_equal=True, source_offset=32 * keys.index(key), node_sha256=sha(node),
            ours_sha256=sha(o["vtable"]),
            relocations=[dict(offset=0, width=8, kind=R_RELATIVE, addend=drop),
                         dict(offset=24, width=8, kind=R_RELATIVE, addend=slot)]))
    return rows, refused, blob, [[k[0], k[1], mine[k]["type"], mine[k]["drop"], mine[k]["method"]] for k in keys]


def shard(rows):
    out = []
    for i, r in enumerate(rows):
        w = dict(id="node115-fdc-debug-drop-vtable-%s" % r["address"][2:], target="node115", component=r["component"])
        if r["dependency"]:
            w["dependency"] = r["dependency"]
        w.update(
            label=LABEL % (r["drop_target"], r["node_words"][1], r["node_words"][2], r["slot_window"], r["slot_target"], r["address"]),
            section=".data.rel.ro", address=int(r["address"], 16), size=32, target_body_sha256=r["node_sha256"],
            source=dict(path=REL + "/vtables.bin", encoding="binary", offset=r["source_offset"], length=32,
                        body_sha256=r["ours_sha256"]),
            source_kind="rustc 1.95.0 compiled vtable of %s (crate in %s/crate); the drop and method words are zero-filled "
                        "R_X86_64_RELATIVE slots whose addends come from the 115 .rela.dyn" % (r["ours_type"], REL),
            boundary_basis="Complete dyn Debug vtable: drop_in_place, size, align and the one fmt slot (Debug has a single "
                           "method and no supertrait); both slots start registered code windows",
            evidence=REL + "/records.json",
            relocations=dict(path=REL + "/records.json", pointer=["vtables", i, "relocations"]))
        out.append(w)
    return dict(schema_version=1, windows=[], data_windows=out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    img = ownership.Image(ownership.TARGET.read_bytes())
    if args.write:
        write_targets(img)
    rows, refused, blob, rebuilt = build(img)
    records = dict(target_sha256=ownership.SHA, issue=3906, ours_elf_sha256=sha((HERE / "ours.elf").read_bytes()),
                   rebuilt=rebuilt, refused=refused, vtables=rows)
    text = json.dumps(records, indent=1) + "\n"
    doc = json.dumps(shard(rows), indent=1) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text, encoding="utf-8")
        (HERE / "vtables.bin").write_bytes(blob)
        SHARD.write_text(doc, encoding="utf-8")
    if (HERE / "records.json").read_text(encoding="utf-8") != text or (HERE / "vtables.bin").read_bytes() != blob:
        raise ValueError("records.json or vtables.bin differs from the recomputation")
    if SHARD.read_text(encoding="utf-8") != doc:
        raise ValueError("data-window shard differs from the recomputation")
    print("target", ownership.SHA)
    print("ours.elf", records["ours_elf_sha256"])
    for k in rebuilt:
        print("rebuilt", *k)
    for r in rows:
        print(r["address"], "drop", r["drop_target"], "fmt", r["slot_target"],
              r["component"] + ("/" + r["dependency"] if r["dependency"] else ""),
              "words", r["node_words"][1:3], "as", r["ours_type"], "slot", r["slot_window"])
    for va, why in refused:
        print("refused", va, why)
    comps = dict()
    for r in rows:
        comps[r["component"]] = comps.get(r["component"], 0) + 1
    print("owners", " ".join("%s=%d" % kv for kv in sorted(comps.items())))
    print("vtables", len(rows), "bytes", 32 * len(rows), "refused", len(refused))


if __name__ == "__main__":
    main()
