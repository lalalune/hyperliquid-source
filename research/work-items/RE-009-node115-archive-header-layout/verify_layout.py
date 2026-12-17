"""Recover checked archive header boundaries independently of the row stride."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
ADMISSION = HERE / "admission"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-joins"))
from verify_join import (FREE, Image, Object, PANIC, SHA256, UNWIND, at, compare,
                         destination, import_name, load_image, relative, require, sha, signed)

CONVERT, ADMIT, ROW = 0x176cc20, 0x41d5d90, 0x230e6e0
RECEIPTS, SYSTEM = 0x2315060, 0x2312560
# Target store, Rust store offset, destination displacement and width.
STORES = ((0x176cda1, 0xf6, 0x300, 8), (0x176cdac, 0x101, 0x308, 1),
          (0x176cd4c, 0x117, 0x309, 16), (0x176cd45, 0x11f, 0x319, 16),
          (0x176cd79, 0x13b, 0x330, 16), (0x176cd80, 0x143, 0x340, 16),
          (0x176cd87, 0x14b, 0x350, 16), (0x176cd8e, 0x153, 0x360, 16),
          (0x176cd9a, 0x160, 0x370, 8))
RELEASE = {
    0x230e701: 0x330, 0x230e70d: 0x378, 0x230e719: 0x390, 0x230e747: 0x3a8,
    0x230e8c4: 0x330, 0x230e8d0: 0x378, 0x230e8dc: 0x390, 0x230e8e8: 0x3a8,
}
RECEIPT = (0x2310540, None, "wire..ReceiptWire")
FIELDS = {
    RECEIPTS: {46: RECEIPT, 92: FREE, 142: RECEIPT, 174: FREE, 182: UNWIND, 188: PANIC},
    SYSTEM: {8: (0x2327e80, None, "ops..drop..Drop"), 43: FREE, 82: FREE, 90: UNWIND},
}


def decode(code, start):
    ops = {i.address: i for i in md.disasm(code, start)}
    require(sum(i.size for i in ops.values()) == len(code), "incomplete decode")
    return ops


def stores(ops, rebuilt):
    for site, off, disp, width in STORES:
        op = ops[off if rebuilt else site]
        dst, src = op.operands
        base = cs.x86.X86_REG_R14 if rebuilt else cs.x86.X86_REG_RBX
        require(op.mnemonic in ("mov", "movups") and dst.type == cs.x86.X86_OP_MEM
                and dst.mem.base == base and not dst.mem.index and dst.mem.disp == disp
                and dst.size == width, f"write {site:#x}")
        if disp < 0x309:
            require(src.type == cs.x86.X86_OP_IMM and src.imm == (2 if disp == 0x300 else 1),
                    "state")


def layout(node):
    receipt = []
    for start in (CONVERT, ROW):
        _, end = node.exact_fde(start)
        raw = at(node, start, end-start)
        ops = decode(raw, start)
        if start == CONVERT:
            stores(ops, False)
            for site, offset in [(0x176cc49, 0x320), (0x176ccf0, 0x300)]:
                require(ops[site].disp == offset, "input field")
            require(ops[0x176cd58].operands[1].imm == 0x300, "header copy")
        else:
            for site, offset in RELEASE.items():
                op = ops[site]
                require((op.operands[1].imm if op.mnemonic == "add" else op.disp) == offset,
                        "row release")
            for site, callee in [(0x230e708, 0x23046c0), (0x230e714, RECEIPTS), (0x230e723, 0x2327e80),
                                 (0x230e8cb, 0x23046c0), (0x230e8d7, RECEIPTS), (0x230e8e3, SYSTEM),
                                 (0x230e8f2, 0x2306750), (0x2aa2710, ROW), (0x2a0b120, ROW)]:
                require(relative(node, site, b"\xe8") == callee, "row call")
        receipt.append(dict(start=start, end=end, target_hex=raw.hex(), sha256=sha(raw)))
    versions = []
    for records, source in [("pre-header.json", "pre-header.hex"), ("records.json", "rebuilt.hex")]:
        data = json.loads((ADMISSION/records).read_bytes())
        buf = bytes.fromhex((ADMISSION/source).read_text())
        require(data["target_sha256"] == SHA256, "image")
        bodies = {}
        for entry in data["records"]:
            va = entry["start"]
            if va not in (CONVERT, ADMIT):
                continue
            lo = entry["source_offset"]
            code = buf[lo:lo+entry["source_size"]]
            require(entry["comparison"] is None and sha(code) == entry["source_body_sha256"]
                    and sha(at(node, va, entry["end"]-va)) == entry["target_body_sha256"], "projection")
            bodies[va] = decode(code, 0)
        versions.append(bodies)
    old, new = versions
    stores(new[CONVERT], True)
    for site, off, disp, width in STORES:
        require(old[CONVERT][off].disp == disp + (0x48 if disp < 0x330 else -0x30), "old layout")
    changes = []
    for va, count in [(CONVERT, 9), (ADMIT, 14)]:
        changed = []
        for i, j in zip(old[va].values(), new[va].values(), strict=True):
            if i.bytes == j.bytes:
                continue
            off = i.disp_offset
            require(i.address == j.address and i.size == j.size and i.disp_size == j.disp_size == 4
                    and j.disp_offset == off and i.bytes[:off]+i.bytes[off+4:] == j.bytes[:off]+j.bytes[off+4:]
                    and j.disp-i.disp in (-0x48, 0x30), "non-layout change")
            changed.append((i.address, i.disp, j.disp))
        require(len(changed) == count, "field accesses")
        changes.append(dict(start=va, offsets=changed))
    return dict(targets=receipt, changes=changes)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def extent(image, start):
    return at(image, start, image.exact_fde(start)[1]-start)


def controls(raw, start, rebuilt):
    for site, off, disp, width in STORES:
        pos = off if rebuilt else site
        op = decode(raw, start)[pos]
        for offset in [op.disp_offset] + ([op.imm_offset] if disp < 0x309 else []):
            changed = bytearray(raw)
            changed[pos-start+offset] ^= 1
            try:
                stores(decode(bytes(changed), start), rebuilt)
            except ValueError:
                continue
            raise ValueError(f"accepted field change {pos:#x}")


def locate(linked, names):
    # These row drops inline different parts of Vec cleanup in different
    # codegen units. Require the field address before each out-of-line call.
    selected = {}
    for size, offset, disp, target in [(693, 0x1ec, 0x378, RECEIPTS), (524, 0x1e4, 0x390, SYSTEM)]:
        parents = [va for va, group in names.items() if any(
            "drop_in_place$LT$node115_archive_block..EvmArchive" in label
            and "checked..CheckedBlock" in label and n == size for label, n in group.items())]
        require(len(parents) == 2, "row copies")
        for va in parents:
            parent = extent(linked, va)
            ops = decode(parent, 0)
            require(len(parent) == size and any(i.mnemonic == "lea" and i.disp == 0x330
                                                for i in ops.values()), "body field")
            op = ops[offset-7]
            require(op.mnemonic == "lea" and op.disp == disp and
                    op.operands[0].reg == cs.x86.X86_REG_RDI and
                    op.operands[1].mem.base == cs.x86.X86_REG_RBX, "vector address")
            selected.setdefault(target, []).append(relative(linked, va+offset, b"\xe8"))
    return selected


def bound(start, raw, code, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], "instructions")
    for off, (dest, _, _) in FIELDS[start].items():
        require(start+off+4+signed(raw, off) == dest, "operand")
    return result


def verify(binary):
    node = load_image()
    evidence = layout(node)
    controls(extent(node, CONVERT), CONVERT, False)
    converted = next(e for e in json.loads((ADMISSION/"records.json").read_bytes())["records"]
                     if e["start"] == CONVERT)
    start = converted["source_offset"]
    controls(bytes.fromhex((ADMISSION/"rebuilt.hex").read_text())[start:start+converted["source_size"]], 0, True)
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            a, size, _, name = line.split()
            names.setdefault(int(a, 16), {})[name] = int(size, 16)
    selected = locate(linked, names)
    deps = binary.parent/"deps"
    stem, = [f.name for f in deps.glob("block_join-*") if f.samefile(binary)]
    objects = {}
    for f in sorted(deps.glob(stem+".*.o")):
        if ".block_join." not in f.name and ".node115_archive_block-" not in f.name:
            continue
        blob = f.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = Object(blob)
        for sec, (name, code, fields) in obj.functions.items():
            objects.setdefault(name, []).append((obj, sec))
    def available(obj, sec, va):
        # A local FUNC can have the same symbol and extent in several
        # codegen units. Select by the linked callee at each actual edge.
        for off, kind, _, (label, _, _) in obj.edges(sec):
            if kind == 2 or label == "_Unwind_Resume":
                continue
            addr = destination(linked, va, off)
            if kind == 9:
                addr = linked.relative().get(addr)
            if label.removeprefix(".text.") not in names.get(addr, {}):
                return False
        return True

    bodies, rows = bytearray(), []
    for start, children in selected.items():
        expected = FIELDS[start]
        role, tag = ("Archive receipt vector release", "ReceiptWire") if start == RECEIPTS else (
            "Archive system transaction vector release", "SystemTxWire")
        for va in sorted(set(children)):
            raw = extent(node, start)
            live = extent(linked, va)
            require(len(live) == len(raw), f"live extent {start:#x}")
            candidates = [(obj, sec) for name, size in names[va].items()
                          if tag in name and size == len(raw)
                          for obj, sec in objects.get(name, ())
                          if len(obj.functions[sec][1]) == size and available(obj, sec, va)]
            require(candidates, f"no object {start:#x}")
            (obj, sec), *rest = candidates
            symbol, code, fields = obj.functions[sec]
            def operands(unit, key):
                return [(o, k, a, label.removeprefix(".text."))
                        for o, k, a, (label, _, _) in unit.edges(key)]
            require(all(other.functions[key] == obj.functions[sec] and
                        operands(other, key) == operands(obj, sec) for other, key in rest), "alias")
            require(code == obj.data[sec] and [o for o, _, _ in fields] == list(expected), "fields")
            masks = [dict(offset=o, kind=k, addend=a) for o, k, a in fields]
            require(compare(code, live, masks)["relocation_qualified"], "linked body")
            ins = list(md.disasm(raw, start))
            require(sum(i.size for i in ins) == len(raw), "decode")
            refs = []
            for field, edge in zip(fields, obj.edges(sec), strict=True):
                o, k, add, (label, _, _) = edge
                dest, resolved, typ = expected[o]
                kind = 4 if resolved is None else 9
                require((o, k, add) == field == (o, kind, -4) and code[o:o+4] == bytes(4)
                        and typ in label, f"binding {start:#x}+{o} {label}")
                op, = [i for i in ins if i.address+i.size == start+o+4]
                require((op.imm_size if k == 4 else op.disp_size) == 4, "operand size")
                ld = destination(linked, va, o)
                ref = dict(offset=o, destination=dest, resolved=resolved, symbol=label.removeprefix(".text."))
                if dest == UNWIND[0]:
                    for img, stub in ((linked, ld), (node, dest)):
                        require(import_name(img, relative(img, stub, b"\xff\x25"), True) == typ, "PLT")
                else:
                    if resolved is not None:
                        require(node.relative()[dest] == resolved, "GOT")
                        ld = linked.relative()[ld]
                    require(label.removeprefix(".text.") in names[ld], "callee")
                    if resolved is None:
                        ref["target_size"] = len(extent(node, dest))
                        ref["linked_size"] = len(extent(linked, ld))
                refs.append(ref)
            comparison = bound(start, raw, code, masks)
            for j in range(len(raw)):
                changed = bytearray(raw)
                changed[j] ^= 1
                try:
                    bound(start, changed, code, masks)
                except ValueError:
                    continue
                raise ValueError(f"accepted {start+j:#x}")
            row = dict(start=start, end=start+len(raw), role=role, symbol=symbol,
                       target_hex=raw.hex(), target_body_sha256=sha(raw),
                       source_offset=len(bodies), source_body_sha256=sha(code),
                       relocations=masks, references=refs, comparison=comparison)
            if rows and rows[-1]["start"] == start:
                row["source_offset"] -= len(code)
                require(rows[-1] == row, "different linked children")
                continue
            rows.append(row)
            bodies.extend(code)
    return dict(target_sha256=SHA256, records=rows, **evidence), bodies.hex()+"\n"
if __name__ == "__main__":
    from replay import verify_export
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-admission"))
    import verify_admission
    prior, raw = verify_admission.verify(load_image(), args.binary.parent.parent)
    verify_export(ADMISSION / "records.json", json.dumps(prior, indent=2) + "\n")
    verify_export(ADMISSION / "rebuilt.hex", raw)
    report, text = verify(args.binary)
    for filename, value in (("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)):
        path = HERE/filename
        if args.write:
            path.write_text(value)
        verify_export(path, value)
    print(SHA256, "Capstone", cs.__version__)
    print("9 constructor stores, 8 release operands, 23 field changes, 22 mutation controls")
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
