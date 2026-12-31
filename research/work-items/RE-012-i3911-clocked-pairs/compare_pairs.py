"""Static comparison of two #115 clocked report paths. Never load the probe as code."""
import argparse
import json
from pathlib import Path
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-012-node115-pool-constructor"))
from proof import (Object, SHA256, Units, compare, displacement, eh_frame_records,
                   image, require, row, sections, sha, stable)

from abci_greeting_115 import uleb

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
FREE, UNWIND = 0x64df4a0, 0x63f0a50
SLOTS = {
    0x64e0990: ("Utc3now", 0x1629690), 0x64e0f80: ("Writer6rolled", 0x1546570),
    FREE: ("_rjem_sdallocx", 0x635de30), 0x64e0020: ("Liner3new", 0x14c3b30),
    0x64e0f88: ("5FLUSH", 0x64ffe50), 0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df498: ("handle_error", 0x141e264),
}
DIRECT = {
    0x14c3950: "Liner4file", 0x1533e80: "flush_buf", 0x14c37f0: "Liner4line",
    0x27860c0: "Query$GT$9serialize", 0x5a2ff40: "NodeIp$GT$9serialize",
    UNWIND: "_Unwind_Resume",
}
for marker, addresses in [
    ("Liner$GT$", [0x2df6940, 0x4e507b0]),
    ("records3put", [0x25ec850, 0x50e9340]),
    ("collect_str", [0x2506050, 0x4fcd860]),
    ("format_escaped_str_contents", [0x25bf330, 0x50a3510]),
    ("io..error..Error", [0x14c4d00, 0x25f9bf0, 0x50f0580]),
    ("do_reserve_and_handle", [0x14cac50, 0x231e050, 0x5963a10]),
]:
    DIRECT.update(dict.fromkeys(addresses, marker))


class Probe(Units):
    def __init__(self, directory):
        self.binary = "probe"
        self.paths, self.all = {}, {}
        for path in sorted(directory.glob("probe.*.o")):
            obj = Object(path)
            self.paths[obj] = path
            for name, sec, pos, size, kind in obj.symbols:
                if name and sec:
                    self.all.setdefault(name, []).append((obj, sec, pos, size, kind))


def instructions(body):
    ops = list(MD.disasm(body, 0))
    require(ops[-1].address + ops[-1].size == len(body), "incomplete decode")
    return ops


def producer(im, ip):
    site, address, label, payload, callee = (
        (0x4fac4c0, 0x4fac49d, b"marking node_ip as verified", "dword ptr [rsp + 0x20], ebp", 0x4e40010)
        if ip else
        (0x2424156, 0x242412f, b"Registering request", "qword ptr [rsp + 0x70], r13", 0x2d4e520))
    start, end = im.fde(site)
    ops = {start+i.address: i for i in instructions(im.read(start, end-start))}
    lea = ops[address]
    va = address + lea.size + lea.disp
    require(lea.mnemonic == "lea" and lea.op_str.startswith("rax, [rip") and
            im.read(va, len(label)) == label, "label")
    p = 0x10 if ip else 0x60
    expected = [f"qword ptr [rsp + {p:#x}], rax", f"qword ptr [rsp + {p+8:#x}], {len(label):#x}", payload]
    require([ops[address+i].op_str for i in [7, 12, 21]] == expected and
            ops[site-5].op_str == f"rdx, [rsp + {p:#x}]" and
            ops[site].bytes[0] == 0xe8 and ops[site].operands[0].imm + start == callee, "producer")
    return dict(fde=[start, end], call=site, label=label.decode(), literal=va,
                start=address, code=im.read(address, site+5-address).hex())


def frames(im, units, fn, info, exact):
    obj, name, sec, src = fn
    with units.paths[obj].open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        sym, = table.get_symbol_by_name(name)
        require(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
                sym["st_size"] == len(src), "STT_FUNC")
        rel = elf.get_section_by_name(".rela.eh_frame")
        link, = (r for r in rel.iter_relocations()
                 if table.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"])
        require((link["r_info_type"], link["r_addend"]) == (2, 0), "frame anchor")
        data = elf.get_section_by_name(".eh_frame").data()
        at = link["r_offset"] - 8
        def extract(buf, pos):
            return buf[pos:pos+4+int.from_bytes(buf[pos:pos+4], "little")]
        compiled, target = extract(data, at), extract(im.blob, info["fde"])
    lsda = ".gcc_except_table." + name
    raw = obj.data[lsda]
    require(info["lsda"] and not list(obj.rela(lsda)) and
            len(raw) == (24 if exact else 40), "LSDA")
    native = im.read(info["lsda"], len(raw))
    require(int.from_bytes(compiled[12:16], "little") == len(src) and
            compiled[16] == target[16] == 4, "FDE range and augmentation")
    if exact:
        require(raw == native and compiled[12:17] == target[12:17] and
                compiled[21:].rstrip(b"\0") == target[21:].rstrip(b"\0"), "caller unwind")
    return dict(source_fde=compiled.hex(), target_fde=target.hex(), source_lsda=raw.hex(),
                target_lsda_prefix=native.hex(), address=info["lsda"])


def bind(im, units, fn, address, body, mapping, expected):
    obj, _, sec, _ = fn
    edges = []
    for (off, kind, add, symbol), dest in zip(obj.rela(sec), expected, strict=True):
        pos = mapping.get(off, off)
        name = stable(symbol[0])
        require(add == -4 and displacement(address, body, pos) == dest, "redirected operand")
        edge = dict(source=off, target=pos, symbol=name, destination=dest)
        if dest in SLOTS:
            marker, pointer = SLOTS[dest]
            require(marker in name and kind == 9 and im.relative()[dest] == pointer, "GOT")
            edge["pointer"] = pointer
        else:
            require(kind == 4 and DIRECT[dest] in name and body[pos-1] == 0xe8, "direct call")
            if dest == UNWIND:
                stub = im.read(dest, 6)
                require(stub[:2] == b"\xff\x25" and
                        im.imports[displacement(dest, stub, 2)] == name, "unwind")
            else:
                child = units.func(obj, symbol)
                r = row(im, units, dest, child, 0)
                edge.update(source_size=len(child[3]), target_size=r["end"]-dest,
                            source_hash=r["source_body_sha256"], target_hash=r["target_body_sha256"],
                            equal_outside_fields=bool(r["comparison"] and r["comparison"]["relocation_qualified"]))
        edges.append(edge)
    return edges


def diagnose(source, target, ip):
    """Check the instruction correspondence only. Do not transform either byte string."""
    require((len(source), len(target)) == (965, 947), "row extents")
    ops = instructions(source)
    native = instructions(target)
    second = 280 if ip else 284
    extra = [198, 202, second, second+4]
    reloads = [i for i in ops if i.address in extra]
    require([i.mnemonic+" "+i.op_str for i in reloads] ==
            ["mov r12, qword ptr [rsp]", "mov rsi, qword ptr [r12 + 0x10]"] * 2, "reloads")
    keep = [i for i in ops if i.address not in extra]
    offsets = {s.address: t.address for s, t in zip(keep, native, strict=True)}
    fields, branches = {}, []
    for s, t in zip(keep, native, strict=True):
        require(s.mnemonic == t.mnemonic and s.size == t.size, "instruction")
        if s.mnemonic.startswith("j"):
            require(s.bytes[:s.imm_offset] == t.bytes[:t.imm_offset] and
                    offsets[s.operands[0].imm] == t.operands[0].imm, "branch target")
            branches.append([s.address, t.address, s.operands[0].imm, t.operands[0].imm])
        elif s.mnemonic == "call":
            require(s.bytes[:-4] == t.bytes[:-4], "transfer")
            fields[s.address+s.size-4] = t.address+t.size-4
        else:
            require(s.bytes == t.bytes, "unexpected non-transfer difference")
    require(len(fields) == 20 and len(native) == 226, "row instruction count")
    return fields, offsets, dict(reloads=extra, branches=branches, source_count=len(ops), native_count=len(native))


def exception_rows(frame, offsets):
    def decode(key):
        buf = bytes.fromhex(frame[key])
        require(buf[:4] == bytes.fromhex("ffff0124") and len(buf) == 40, "call site header")
        pos, rows = 4, []
        while pos < len(buf):
            start, pos = uleb(buf, pos, len(buf))
            length, pos = uleb(buf, pos, len(buf))
            landing, pos = uleb(buf, pos, len(buf))
            action, pos = uleb(buf, pos, len(buf))
            require(action == 0, "cleanup only")
            rows.append([start, start+length, landing])
        return rows

    source, target = decode("source_lsda"), decode("target_lsda_prefix")
    require(len(source) == 6 and [[offsets[v] for v in row] for row in source] == target,
            "exception boundary or landing")
    raw, native = (bytes.fromhex(frame[k])[21:] for k in ("source_fde", "target_fde"))
    # The sole CFI difference is the two-byte DW_CFA_advance_loc2 operand.
    at = raw.index(bytes.fromhex("03a201")) + 1
    require(raw[:at] == native[:at] and native[at:at+2] == b"\x90\x01" and
            raw[at+2:] == native[at+2:] and offsets[14+418] == 14+400, "CFI advance")
    return dict(source=source, target=target)


def keys(im, units, line, ip):
    obj, _, sec, _ = units.child(line, 327, "9serialize")
    refs = [(off, sym) for off, k, add, sym in obj.rela(sec) if (k, add) == (2, -4)]
    literals = [(0x5a2ff82, 0x5a2ff89, b"Ip")] if ip else [
        (0x27860fb, 0x2786107, b"after_round"), (0x278611d, 0x2786129, b"until_block_hash")]
    result = []
    for (off, sym), (lea, size, key) in zip(refs, literals, strict=True):
        owner, segment, pos = units.data(obj, sym)
        op = im.read(lea, 7)
        dest = displacement(lea, op, 3)
        require(op[:3] == b"\x48\x8d\x35" and im.read(size, 5) == b"\xba"+len(key).to_bytes(4, "little")
                and im.read(dest, len(key)) == owner.data[segment][pos:] == key, "key")
        result.append(dict(source_operand=off, load=lea, length_load=size, literal=dest, key=key.decode()))
    return result


def run(im, fdes, path):
    units, wrong = Probe(path/"first"), Probe(path/"control")
    result = []
    for key, ip in [("query", False), ("verified", True)]:
        a, b, drop = (0x4e40010, 0x50e9340, 0x4e507b0) if ip else (0x2d4e520, 0x25ec850, 0x2df6940)
        root = units.func(None, (key, None))
        child = units.child(root, 358, "7records3put")
        parent, line = row(im, units, a, root, 0), row(im, units, b, child, 0)
        for pc, fn, rec in [(a, root, parent), (b, child, line)]:
            rec.pop("source_offset")
            rec["source"] = fn[3].hex()
            rec["unwind"] = frames(im, units, fn, fdes[pc], pc == a)
        require(parent["comparison"]["relocation_qualified"] and line["comparison"] is None, "scope")
        p = bytes.fromhex(parent["target"])
        q = bytes.fromhex(line["target"])
        calls = [0x64e0990, 0x64e0f80, FREE, 0x64e0020, drop, b, 0x64e0f88,
                 0x14c3950, 0x1533e80, 0x14c4d00, UNWIND]
        parent["edges"] = bind(im, units, root, a, p, {}, calls)
        mapping, offsets, line["diagnostic"] = diagnose(child[3], q, ip)
        offsets[len(child[3])] = len(q)
        line["diagnostic"]["exception_rows"] = exception_rows(line["unwind"], offsets)
        require(list(mapping) == [r["offset"] for r in line["relocations"]], "compiler fields")
        stamp, escape, payload, io, grow = (
            (0x4fcd860, 0x50a3510, 0x5a2ff40, 0x50f0580, 0x5963a10) if ip else
            (0x2506050, 0x25bf330, 0x27860c0, 0x25f9bf0, 0x231e050))
        targets = [0x64df480, stamp, escape, payload, FREE, FREE, io, FREE, 0x14c37f0,
                   *([grow]*7), 0x14cac50, 0x64df498, FREE, UNWIND]
        line["edges"] = bind(im, units, child, b, q, mapping, targets)
        line["payload_keys"] = keys(im, units, child, ip)
        bad = wrong.func(None, (key, None))
        bad_line = wrong.child(bad, 358, "7records3put")
        require(bad[3] == root[3], "outer body control")
        if ip:
            try:
                diagnose(bad_line[3], q, ip)
            except ValueError:
                pass
            else:
                raise ValueError("pointer accepted as inline IP")
            require(bad_line[3] == result[0]["control_row"], "borrowed form")
        result.append(dict(producer=producer(im, ip), parent=parent, line=line,
                           control_row=bad_line[3]))
    require(result[0]["parent"]["source"] == result[1]["parent"]["source"] and
            result[0]["line"]["source"] != result[1]["line"]["source"], "sibling roles")
    for r in result:
        r["control_row"] = r["control_row"].hex()
    return result


def controls(r, sibling):
    rec = r["parent"]
    native, raw = bytes.fromhex(rec["target"]), bytes.fromhex(rec["source"])
    def accepts(data):
        return len(data) == len(raw) and compare(raw, data, rec["relocations"])["relocation_qualified"] and all(
            displacement(rec["start"], data, e["target"]) == e["destination"] for e in rec["edges"])
    require(accepts(native) and not accepts(native[:-1]) and not accepts(native+b"\0"), "bounds")
    require(not accepts(bytes.fromhex(sibling["parent"]["target"])), "wrong caller")
    for i in range(len(raw)):
        bad = bytearray(native)
        bad[i] ^= 1
        require(not accepts(bad), "missed byte")
    line = r["line"]
    body = bytes.fromhex(line["target"])
    source = bytes.fromhex(line["source"])
    ip = line["start"] == 0x50e9340
    for bad_target in [body[:-1], body+b"\0", bytes.fromhex(sibling["line"]["target"])]:
        try:
            diagnose(source, bad_target, ip)
        except ValueError:
            continue
        raise ValueError("wrong row")
    for edge in line["edges"]:
        bad = bytearray.fromhex(line["target"])
        bad[edge["target"]] ^= 1
        require(displacement(line["start"], bad, edge["target"]) != edge["destination"], "row redirect")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.first.samefile(args.second), "distinct builds")
    im = image()
    require(sha(im.blob) == SHA256, "capture")
    print("RE-012 #3911 node #115", SHA256)
    fdes = {r["start"]: r for r in eh_frame_records(im.blob, sections(im.blob))[1]}
    rows = run(im, fdes, args.first)
    require(rows == run(im, fdes, args.second), "build drift")
    for i, r in enumerate(rows):
        controls(r, rows[1-i])
        for k in ["parent", "line"]:
            rec = r[k]
            c = rec["comparison"]
            print(hex(rec["start"]), rec["source_size"], rec["end"]-rec["start"],
                  ("raw %s, outside fields %s/%s" % (c["raw_equal_bytes"], c["equal_non_relocation_bytes"],
                                                    c["non_relocation_bytes"])) if c else "extent mismatch",
                  len(rec["edges"]), "bindings")
    print("two builds agree, borrowed-IP control on both builds, 1042 flips, 40 row redirects, 0 new windows")
    doc = json.dumps(dict(target_sha256=SHA256, paths=rows), indent=1, sort_keys=True)+"\n"
    path = HERE/"records.json"
    if args.write:
        path.write_text(doc)
    require(path.read_text() == doc, "record drift")
