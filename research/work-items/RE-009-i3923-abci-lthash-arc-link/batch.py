"""ABCI prefix removal, including the unequal batch and two cleanup paths."""
import io
import sys
import struct

from elftools.elf.elffile import ELFFile

import backend
import revm
from revm import HERE, h, u, SHA, require, sha


def model(source):
    i = source.index("#[inline(never)]\nunsafe fn batch")
    j = source.index("#[no_mangle]", i)
    src = (source[:i]+source[j:]).replace("type Row = (Key, Result<Slot, Error>);",
                                         (HERE/"row.rs").read_text())
    return src.replace("    pub(super) fn get(", (HERE/"batch.rs").read_text()+"    pub(super) fn get(")


def batch_sites(t, elf, target, linked, base, joined=False):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    syms = elf.get_section_by_name(".dynsym")
    imports = {r["r_offset"]: syms.get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 6 and not r["r_addend"]}
    a, b = 0x3d4c440, base
    out = []
    # The generic iterator and promoted DB argument change block offsets.
    probe_ends = (0x1bb, 0x1ad, 0x1fe) if joined else (0x1b9, 0x1ad, 0x201)
    count_branch = 0x1d0 if joined else 0x1d3
    for image, start, ends in [(target, a, (0x1a9, 0x19d, 0x1f0)), (linked, b, probe_ends)]:
        ins = {i.address-start: i for i in md.disasm(image, start)}
        require(sum(i.size for i in ins.values()) == len(image), "decode")
        checks = []
        tag = 0x70 if start == a else 0x80
        for off, dest in zip((0x40, tag+8, 0x1c3 if start == a else count_branch), ends, strict=True):
            branch = ins[off]
            require(branch.mnemonic == "je" and branch.operands[0].imm == start+dest and dest in ins,
                    "branch destination")
            checks.append([off, dest])
        require(ins[tag].op_str == "rcx, qword ptr [rax + 0x38]" and
                ins[tag+4].mnemonic == "cmp" and ins[tag+4].op_str == "rcx, 2", "tag")
        require(ins[ends[-1]+3].mnemonic == "call", "zero-count release")
        out.append(checks)
    bindings = []
    for off, off2, name, va in [
        (0x17, 0x17, "create", 0x5d34a00), (0x17d, 0x18d, "delete", 0x5d34ac0),
        (0x1bb, 0x1cb, "count", 0x5d34a40), (0x1f3, 0x204, "destroy", 0x5d3a910),
        (0x211, 0x222, "destroy", 0x5d3a910), (0x245, 0x25f, "destroy", 0x5d3a910),
    ]:
        if joined and off >= 0x1bb:
            off2 -= 3
        def slot(body, addr, offset):
            require(body[offset:offset+2] == b"\xff\x15", "indirect call")
            return addr+offset+6+struct.unpack_from("<i", body, offset+2)[0]
        x, y = slot(target, a, off), slot(linked, b, off2)
        symbol = "rocksdb_writebatch_"+name
        require(t.relative[x] == va and imports[y] == symbol, "batch import")
        require(t.relative.get(x ^ 1) != va and imports.get(y ^ 1) != symbol, "slot control")
        bindings.append([a+off, x, va, b+off2, y, symbol])
    return dict(branches=out, imports=bindings)


def compare(p, node, t, source, commands, joined=False):
    linked = (p/"linked").read_bytes()
    elf = ELFFile(io.BytesIO(linked))
    text = elf.get_section_by_name(".text")
    symbols = elf.get_section_by_name(".symtab")
    funcs = h.functions(list(sorted(p.glob("linked.linked*.rcgu.o"))), "", strict=False)
    rows, addresses, code = {}, {}, {}
    mismatches = {}
    selectors = [(0x3c27d10, "remove_batch"), (0x3cfb490, "drop_in_place$LT$alloc..vec..Vec"),
                      (0x3d4c440, "5batch17h"), (0x3d47d20, "8slot_key17h"),
                      (0x3d9e820, "6concat17h"), (0x3d56240, "IntoIter"),
                      (0x3d57b50, "13release_error17h"), (0x3d5eba0, "DBWithThreadModeInner$GT$5write")]
    unequal = {0x3d4c440, 0x3d5eba0}
    if joined:
        selectors.append((0x3da4c20, "_ZN70_$LT$alloc..vec..Vec"))
        unequal = {0x3d4c440, 0x3da4c20}
    for va, token in selectors:
        if va == 0x3da4c20:
            token, = [b["symbol"] for b in rows["0x3cfb490"]["bindings"] if b["node"] == hex(va)]
        fn, = [f for f in funcs if token in f.name and
               (va in unequal or len(f.body) == len(node.body(va)))]
        sym, = symbols.get_symbol_by_name(fn.name)
        addr = sym["st_value"]
        i = addr-text["sh_addr"]
        data = text.data()[i:i+sym["st_size"]]
        require(sym["st_info"]["type"] == "STT_FUNC" and len(data) == len(fn.body) and
                h.byte_progress.compare(fn.body, data, fn.relocations)["relocation_qualified"], "link")
        addresses[va], code[va] = addr, data
        target = node.body(va)
        require(t.body(va) == target and t.fdes[va]["end"] == va + len(target), "FDE")
        if va in unequal:
            require(len(data) != len(target), "review extent")
            mismatches[hex(va)] = dict(target=[va, len(target), sha(target)], linked=[addr, len(data), sha(data)],
                                       object=sha(fn.body), fde=t.fdes[va], fields=fn.relocations)
            continue
        row = h.match(node, va, fn)
        require(row and row["consistent"], hex(va))
        if t.fdes[va]["lsda"] is not None:
            obj = ELFFile(io.BytesIO(fn.obj.data))
            row["lsda_hex"] = obj.get_section_by_name(".gcc_except_table."+fn.name).data().hex()
        row.update(linked_va=addr, linked_sha256=sha(data))
        rows[hex(va)] = row
    revm.frames(t, elf, rows, linked)

    calls = []
    if joined:
        calls, full = revm.inspect(p, node, t, True)
        for key in rows.keys() & full.keys():
            require(rows[key]["linked_va"] == full[key]["linked_va"] and
                    rows[key]["linked_sha256"] == full[key]["linked_sha256"], "different build")
        rows.update(full)
        calls = list(calls)
    def destination(start, body, offset):
        require(body[offset] == 0xe8, "direct call")
        return start + offset + 5 + struct.unpack_from("<i", body, offset+1)[0]

    def edge(va, site, offset, dst):
        src = addresses[va]
        require(destination(va, node.body(va), site-va) == dst and
                destination(src, code[va], offset) == addresses[dst], "edge")
        for start, body, pos, goal in [(va, node.body(va), site-va, dst),
                                       (src, code[va], offset, addresses[dst])]:
            changed = bytearray(body)
            changed[pos+1] ^= 1
            require(destination(start, changed, pos) != goal, "displacement edit")
        calls.append([site, dst, src+offset, addresses[dst]])

    edge(0x3c27d10, 0x3c27ee9, 0x1d9, 0x3d4c440)
    edge(0x3c27d10, 0x3c27f0f, 0x1ff, 0x3cfb490)
    for site, off, dst in [(0x3d4c563, 0x133, 0x3d47d20), (0x3d4c590, 0x160, 0x3d9e820),
                            (0x3d4c5f3, 0x1c3, 0x3d56240), (0x3d4c613, 0x1e4, 0x3d5eba0),
                            (0x3d4c67d, 0x257, 0x3d56240)]:
        if joined and site >= 0x3d4c5f3:
            off -= 3
        edge(0x3d4c440, site, off, dst)
    if joined:
        edge(0x3cfb490, 0x3cfb497, 7, 0x3da4c20)
        addresses[0x3d54580] = rows["0x3d54580"]["linked_va"]
        edge(0x3d4c440, 0x3d4c665, 0x23c, 0x3d54580)
    edge(0x3d56240, 0x3d56353, 0x113, 0x3d57b50)
    return dict(target=SHA, source_sha256=sha(source.encode()), commands=commands, rows=rows,
                calls=calls, mismatch=mismatches,
                batch=batch_sites(t, elf, node.body(0x3d4c440), code[0x3d4c440], addresses[0x3d4c440], joined))


if __name__ == '__main__':
    node, t = h.Node(), u.Target()
    def build():
        return revm.build(node, t, backend, True, sys.modules[__name__])
    result = build()
    require(result == build(), "build drift")
    print(SHA)
    print(result["batch"])
    for va, row in result["rows"].items():
        print(va, row["comparison"])
    for call in result["calls"]:
        print(*map(hex, call))
    for va, diff in result["mismatch"].items():
        print("mismatch", va, diff["target"], diff["linked"])
    path = HERE/"batch.json"
    if "--record" in sys.argv:
        path.write_bytes(h.dump(result))
    require(path.read_bytes() == h.dump(result), "record drift")
