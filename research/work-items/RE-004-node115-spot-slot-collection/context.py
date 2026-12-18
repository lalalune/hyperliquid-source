"""Audit the collector's incoming conversion and the two slab scans."""
import io
import json
import struct
import sys
from pathlib import Path

from census import (CONVERT, DIGEST, ELFFile, HERE, START, base, check,
                    read, sha, twins)


def projection(data):
    # The initial walk and the continuation use distinct registers.
    ops = {i.address: (i.mnemonic, i.op_str) for i in base.decode(data, START)}
    for boundary, load, first, retry, base_reg, index in (
        (0x22bb494, 0x22bb4b9, 0x22bb522, 0x22bb330, "rax", "rcx"),
        (0x22bb694, 0x22bb69e, 0x22bb6c3, 0x22bb590, "rcx", "rdx"),
    ):
        check(ops[boundary] == ("cmp", f"{index}, qword ptr [r13 + 0x10]"), "slab limit")
        check(ops[boundary+4] == ("jae", hex(retry)), "unsigned slot guard")
        check(ops[load] == ("mov", f"{base_reg}, qword ptr [r13 + 8]"), "slab base")
        check(ops[load+4] == ("imul", f"{index}, {index}, 0x110"), "stride")
        check(ops[load+11] == ("cmp", f"dword ptr [{base_reg} + {index}], 2"), "vacancy")
        check(ops[load+15] == ("je", hex(retry)), "vacancy branch")
        check(ops[load+21] == ("add", f"{base_reg}, {index}"), "record pointer")
        check(ops[load+24] == ("cmp", f"byte ptr [{base_reg} + 0xc0], 1"), "exclusion")
        check(ops[load+31] == ("je", hex(retry)), "exclusion branch")
        check(ops[first] == ("mov", ("r14" if first == 0x22bb522 else "rcx")
                             + f", qword ptr [{base_reg} + 0xf0]"), "ID")
    check(ops[0x22bb4de] == ("jmp", "0x22bb522"), "first success")
    check(ops[0x22bb31d] == ("mov", "r13, qword ptr [rsi + 0x48]"), "captured slab")


def audit(path):
    im = base.ref.x.load_image(expected=DIGEST)
    data = read(im, START, 1409)
    projection(data)
    controls = {}
    for site in (0x22bb497, 0x22bb4c0, 0x22bb4c7, 0x22bb4d7, 0x22bb525,
                 0x22bb697, 0x22bb6a5, 0x22bb6ac, 0x22bb6bc, 0x22bb6c6):
        changed = bytearray(data)
        changed[site-START] ^= 1
        try:
            projection(bytes(changed))
        except ValueError as e:
            controls[hex(site)] = str(e)
        else:
            raise ValueError("accepted operand change")
    va, end = im.exact_fde(CONVERT)
    check(end-va == 601, "conversion FDE")
    target = read(im, va, end-va)
    ops = {i.address: i for i in base.decode(target, va)}
    for site, expected in [(0x23e0ded, "rax, [rbx + 0x80]"),
                           (0x23e0df4, "rcx, qword ptr [r12 + 0x40]"),
                           (0x23e0df9, "rdx, qword ptr [r12 + 0x48]"),
                           (0x23e0e0c, "rdi, qword ptr [r12 + 0x50]"),
                           (0x23e0e4f, "qword ptr [rsp + 0x90], rax"),
                           (0x23e0e5c, "rsi, [rsp + 0x48]"),
                           (0x23e0e61, hex(START))]:
        check(ops[site].op_str == expected, "conversion")
    fields = []
    for site, dest in [(0x23e0cea, 0x64dfb50), (0x23e0d96, 0x24c6ea0), (0x23e0e61, START)]:
        i = ops[site]
        check(i.disp_size + i.imm_size == 4, "field")
        pos = site-va+i.size-4
        check(va+pos+4+struct.unpack_from("<i", target, pos)[0] == dest, "destination")
        fields.append(dict(offset=pos))
    candidates = twins(im, target, fields)
    check(candidates == ["0x23e0a30", "0x23e0c90", "0x58ef290", "0x58ef4f0"], "shape")
    other = read(im, 0x23e0a30, 601)
    check(im.exact_fde(0x23e0a30)[1] == 0x23e0c89, "second extent")
    for field in fields:
        pos = field["offset"]
        check(struct.unpack_from("<i", other, pos)[0] - struct.unpack_from("<i", target, pos)[0]
              == va-0x23e0a30, "second destinations")
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in path.glob("probe.probe*.rcgu.o")]
    (obj, sec), = [(o, s) for o in objects for s in o.iter_sections()
                   if s.name.startswith(".text.") and "7convert17" in s.name]
    name = sec.name[6:]
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == len(sec.data()) == 580
          and sym["st_value"] == 0, "converter extent")
    refs = base.references(obj, name)
    record, = json.loads((HERE/"census.json").read_bytes())["records"]
    check(refs[0x1d0][2].name == record["name"], "same collector")
    source = base.contents(obj, refs[0x1d0][2], objects)
    check(sha(source) == record["source_body_sha256"], "collector bytes")
    return dict(digest=DIGEST, operand_controls=controls, converter_callers=base.callers(
        im, va, [0x22b3e0e]), target=[va, end, sha(target)], source=[name, len(sec.data()), sha(sec.data())],
        source_hex=sec.data().hex(), source_fields=[[off, t, a, s.name or obj.get_section(
            s["st_shndx"]).name] for off, (t, a, s) in refs.items()], shape_hits=candidates,
        compared_target_fields=fields, credited_converter_bytes=0)


if __name__ == "__main__":
    result = audit(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True, indent=2))
