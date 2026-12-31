"""RE-011 #3918: compare the dyn serde::de::Expected vtables of evm visitor types in node #115 with rebuilt ones.

nodes.tsv freezes the 114 node vtables [null, 0, 1, slot] whose single slot is a registered evm window labelled as a
Visitor::expecting body (found with the RE-001 vtable decoder, see README); its third column names
the data window that already registers a vtable, and such rows are compared but not registered again. ours.elf is the crate in crate/ built with
rustc 1.95.0 (rebuild.log). A node vtable pairs with a rebuilt one only when the 32 bytes are equal, the only dynamic
relocation is RELATIVE at +24 naming the slot, the slot body has the rebuilt length, equal bytes outside rip-relative
displacement fields, no direct outside call or jump, and loads the same text with the length in edx.
"""
import argparse, hashlib, io, json, re, struct, sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = str(HERE.relative_to(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-function-owners"))
import byte_progress  # noqa: E402
import decode  # noqa: E402

SHARD = ROOT / "research/data-windows/fp-evm-expected-vtables.json"
R_RELATIVE = 8
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def shape(body, va, read):
    """Masked rip-relative displacement offsets, the text loaded by lea with the length in edx, and whether the body
    has no direct call or jump that leaves it."""
    mask, lea, length, closed = set(), None, None, True
    for i in CS.disasm(body, va):
        if i.disp_offset and "rip" in i.op_str:
            mask.update(range(i.address - va + i.disp_offset, i.address - va + i.disp_offset + i.disp_size))
            if i.mnemonic == "lea":
                lea = i.address + i.size + i.disp
        m = re.fullmatch(r"edx, (0x[0-9a-f]+|[0-9]+)", i.op_str)
        if i.mnemonic == "mov" and m:
            length = int(m[1], 0)
        if i.mnemonic in ("call", "jmp") and re.fullmatch(r"0x[0-9a-f]+", i.op_str):
            closed = False
    text = read(lea, length) if lea is not None and length else None
    return mask, text, closed


def type_name(text):
    if text.startswith("struct variant "):
        a, b = text[len("struct variant "):].split("::")
        return a + b + "Variant"
    if text.startswith("struct "):
        return text[len("struct "):]
    return text[len("enum "):] + "Enum"


def ours():
    """Every vtable of ours.elf whose only dynamic relocation is a RELATIVE word at +24 naming an Expected::fmt."""
    data = (HERE / "ours.elf").read_bytes()
    elf = ELFFile(io.BytesIO(data))
    secs = [s for s in elf.iter_sections() if s["sh_addr"] and s["sh_type"] != "SHT_NOBITS"]

    def read(va, n):
        s = [s for s in secs if va in range(s["sh_addr"], s["sh_addr"] + s["sh_size"])][0]
        return data[s["sh_offset"] + va - s["sh_addr"]:s["sh_offset"] + va - s["sh_addr"] + n]
    dyn = {r["r_offset"]: (r["r_info_type"], r["r_addend"]) for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    funcs = {f["st_value"]: f for f in elf.get_section_by_name(".symtab").iter_symbols() if f["st_info"]["type"] == "STT_FUNC"}
    out = []
    for place, (kind, fn) in sorted(dyn.items()):
        if kind != R_RELATIVE or fn not in funcs or "serde_core..de..Expected$GT$3fmt" not in funcs[fn].name:
            continue
        va = place - 24
        if {p - va: dyn[p] for p in range(va, va + 32) if p in dyn} != {24: (R_RELATIVE, fn)}:
            continue
        body = read(fn, funcs[fn]["st_size"])
        mask, text, closed = shape(body, fn, read)
        out.append(dict(va=va, vtable=read(va, 32), fn=fn, name=funcs[fn].name, body=body, mask=mask, text=text, closed=closed))
    return out


def slot_windows():
    out = {}
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("target") == "node115":
            out.setdefault(w["start"], w)
    return out


def pair(node, body, fn, img, mine, relative):
    mask, text, closed = shape(body, fn, lambda a, n: img.read(".rodata", a, n))
    if not closed or relative != {24: fn}:
        return []
    return [k for k, o in enumerate(mine) if o["vtable"] == node and o["text"] == text and o["mask"] == mask
            and o["closed"] and len(o["body"]) == len(body)
            and all(a == b for i, (a, b) in enumerate(zip(body, o["body"])) if i not in mask)]


def build():
    img = decode.Image()
    mine = ours()
    slots = slot_windows()
    rows = []
    for line in (HERE / "nodes.tsv").read_text().splitlines()[1:]:
        cols = line.split("\t")
        va, fn = int(cols[0], 16), int(cols[1], 16)
        w = slots[fn]
        node = img.read(".data.rel.ro", va, 32)
        body = img.read(".text", fn, w["end"] - w["start"])
        relative = {p - va: img.relative[p] for p in range(va, va + 32) if p in img.relative}
        hits = pair(node, body, fn, img, mine, relative)
        if len(hits) != 1:
            raise ValueError("%#x pairs with %d rebuilt vtables" % (va, len(hits)))
        o = mine[hits[0]]
        text = o["text"].decode()
        rows.append(dict(
            address=hex(va), type=type_name(text), text=text, slot_target=hex(fn), slot_window=w["id"],
            slot_label=w["label"], component=w["component"], dependency=w.get("dependency"),
            ours_vtable=hex(o["va"]), ours_fmt=o["name"], node_words=list(struct.unpack("<4Q", node)),
            node_dynamic_relocations={str(k): hex(v) for k, v in relative.items()}, fmt_length=len(body),
            fmt_masked_offsets=sorted(o["mask"]), source_offset=32 * hits[0], node_sha256=sha(node),
            ours_sha256=sha(o["vtable"]), already_registered=cols[2] or None, relocations=[dict(offset=24, width=8, kind=R_RELATIVE, addend=fn)]))
    return rows, b"".join(o["vtable"] for o in mine), mine, img


def controls(rows, mine, img):
    """Each change must stop the pairing: a flipped byte outside the masked fields of the slot body, a text length one
    byte shorter, a size word of 8, and a second dynamic relocation at +0. The unchanged inputs must pair once."""
    r = rows[0]
    va, fn = int(r["address"], 16), int(r["slot_target"], 16)
    node = img.read(".data.rel.ro", va, 32)
    body = img.read(".text", fn, r["fmt_length"])
    keep = [i for i in range(len(body)) if i not in r["fmt_masked_offsets"]]
    flipped = bytearray(body)
    flipped[keep[0]] ^= 1
    shorter = bytearray(body)
    i = body.index(b"\xba") + 1
    struct.pack_into("<I", shorter, i, struct.unpack_from("<I", body, i)[0] - 1)
    sized = bytearray(node)
    sized[8] = 8
    out = dict(flipped_slot_byte=pair(node, bytes(flipped), fn, img, mine, {24: fn}),
               shorter_text=pair(node, bytes(shorter), fn, img, mine, {24: fn}),
               size_word_8=pair(bytes(sized), body, fn, img, mine, {24: fn}),
               extra_drop_relocation=pair(node, body, fn, img, mine, {0: fn, 24: fn}),
               unchanged=pair(node, body, fn, img, mine, {24: fn}))
    return {k: len(v) for k, v in out.items()}


def shard(rows):
    windows = []
    for i, r in enumerate(rows):
        if r["already_registered"]:
            continue
        w = {"id": "node115-evm-expected-vtable-%s" % r["address"][2:], "target": "node115", "component": r["component"],
             "label": "<%sVisitor as serde_core::de::Expected> vtable (%s)" % (r["type"], r["address"]),
             "section": ".data.rel.ro", "address": int(r["address"], 16), "size": 32,
             "target_body_sha256": r["node_sha256"],
             "source": {"path": REL + "/vtables.bin", "encoding": "binary", "offset": r["source_offset"], "length": 32,
                        "body_sha256": r["ours_sha256"]},
             "source_kind": "rustc 1.95.0 compiled vtable (crate in " + REL + "/crate)",
             "boundary_basis": "Complete rebuilt single-method vtable: null drop, size 0, align 1 and one Expected::fmt slot",
             "evidence": REL + "/records.json",
             "relocations": {"path": REL + "/records.json", "pointer": ["vtables", i, "relocations"]}}
        if r["dependency"]:
            w["dependency"] = r["dependency"]
        windows.append(w)
    return {"schema_version": 1, "windows": [], "data_windows": windows}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows, blob, mine, img = build()
    ctl = controls(rows, mine, img)
    records = {"target_sha256": sha(img.data), "issue": 3918, "ours_elf_sha256": sha((HERE / "ours.elf").read_bytes()),
               "ours_slots": [o["name"] for o in mine], "negative_controls": ctl, "vtables": rows}
    text = json.dumps(records, indent=1, sort_keys=True) + "\n"
    doc = json.dumps(shard(rows), indent=1, sort_keys=True) + "\n"
    if args.write:
        (HERE / "records.json").write_text(text)
        (HERE / "vtables.bin").write_bytes(blob)
        SHARD.write_text(doc)
    if (HERE / "records.json").read_text() != text or (HERE / "vtables.bin").read_bytes() != blob:
        raise ValueError("records.json or vtables.bin differs from the recomputation")
    if SHARD.read_text() != doc:
        raise ValueError("data-window shard differs from the recomputation")
    print("target", records["target_sha256"])
    print("ours.elf", records["ours_elf_sha256"], "rebuilt vtables", len(mine), "texts", len({o["text"] for o in mine}))
    for r in rows:
        print(r["address"], r["slot_target"], "%-34s" % r["text"], "words", r["node_words"][:3], "dyn",
              r["node_dynamic_relocations"], "fmt", r["fmt_length"], "masked", r["fmt_masked_offsets"], r["component"])
    print("negative controls (pairs found)", ctl)
    by = {}
    for r in rows:
        by[r["component"]] = by.get(r["component"], 0) + 1
    print("vtables", len(rows), "paired", len(rows), "bytes", 32 * len(rows), "by component", by)
    new = [r for r in rows if not r["already_registered"]]
    print("registered here", len(new), "bytes", 32 * len(new), "; already registered elsewhere", len(rows) - len(new),
          sorted({r["already_registered"].rsplit("-", 1)[0] for r in rows if r["already_registered"]}))
    if any(ctl[k] for k in ctl if k != "unchanged") or ctl["unchanged"] != 1:
        raise ValueError("a negative control paired")


if __name__ == "__main__":
    main()
