"""RE-001 #3914. Resolve the agent maintenance profile's dependency operands."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from edges import HERE, JEMALLOC, LEAVES, check_tls, digest, m, require, trees

PLACEMENT = (HERE.parent / JEMALLOC).with_name("linked-comparison.json")
EXTRA = {0x635c6d0: "_rjem_je_sdallocx_default", 0x63e8d90: "_rjem_je_sz_boot"}
TABLES = {"_rjem_je_sz_size2index_tab": (0x67277c0, 513),
          "_rjem_je_sz_index2size_tab": (0x6727a00, 232*8)}
# Fixed RELATIVE slots in #115, and the expected role on the probe side.
RUST = {
    0x1689420: (255, 0x64dfa00, 0x167e9d0, "pad_integral"),
    0x1680e40: (26, 0x64e1f20, 0x1680d00, "panic_nounwind_fmt"),
    0x5c826c0: (25, 0x64ec5d8, 0x5c78380, "rust_end_short_backtrace"),
    0x5c827a0: (15, 0x64ec700, 0x5c9af00, "rust_oom"),
}
FOLLOW = {fn: role for _, _, fn, role in RUST.values()}
SECOND = {0x1686260: "write_prefix", 0x1681020: "do_count_chars", 0x5c812d0: "panic_handler",
          0x1680e23: "panic_cannot_unwind", 0x5c78370: "rust_end_short_backtrace"}
MORE_SLOTS = {
    (0x1680e23, 0x10): (0x64e1f18, 0x1680c90, "panic_nounwind"),
    (0x5c812d0, 0x44): (0x64ec640, 0x5c9b316, "panic_with_hook"),
    (0x5c812d0, 0x76): (0x64ec640, 0x5c9b316, "panic_with_hook"),
    (0x5c812d0, 0x8e): (0x64df4a0, 0x635de30, "_rjem_sdallocx"),
    (0x167e9d0, 0xeb): (0x64e1ee0, 0x1681020, "do_count_chars"),
    (0x1680d00, 0x29): (0x64e1f30, 0x5c826c0, "rust_begin_unwind"),
    (0x1680d00, 0x31): (0x64e0588, 0x1680e23, "panic_cannot_unwind"),
    (0x5c9af00, 0x16): (0x64ec5d0, 0x5c78370, "rust_end_short_backtrace"),
}
TEXT_DELTA = 0x635de30 - 0x8f5d0
BSS_DELTA = 0x67277c0 - 0x34b080


def decode(body, base, tls):
    refs = {}
    end = base
    for ins in m.MD.disasm(body, base):
        end = ins.address + ins.size
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                pos = ins.disp_offset
                require(ins.modrm & 0xc7 == 5 and struct.unpack_from("<i", ins.bytes, pos)[0]
                        == op.mem.disp, "displacement width")
                dst = end + op.mem.disp
            elif op.type == X86_OP_IMM and (ins.mnemonic == "call" or ins.mnemonic.startswith("j")):
                if base <= op.imm < base + len(body):
                    continue
                pos, dst = ins.imm_offset, op.imm
                require(ins.imm_size == 4, "branch width")
            elif op.type == X86_OP_IMM and ins.address-base+ins.imm_offset in tls:
                require(ins.mnemonic == "mov" and ins.imm_size == 4, "TLS mov")
                pos, dst = ins.imm_offset, op.imm
            else:
                continue
            off = ins.address-base+pos
            require(off not in refs, "overlap")
            refs[off] = (ins.mnemonic, dst, pos-ins.size)
    require(end == base+len(body), "incomplete decode")
    return refs


def controls(a, b, fields):
    # Both inputs are final links. Compare every opcode including the already
    # relaxed TLS mov, and check the two signed encodings separately.
    size = len(a)
    cursor = 0
    spans = []
    for off, left, right in fields:
        require(cursor <= off <= size-4, "field bounds")
        spans.append((cursor, off, struct.pack("<i", left), struct.pack("<i", right)))
        cursor = off+4

    def valid(u, v):
        return len(u) == len(v) == size and u[cursor:] == v[cursor:] and all(
            u[start:k] == v[start:k] and u[k:k+4] == l and v[k:k+4] == r
            for start, k, l, r in spans)

    require(valid(a, b), "unmasked or encoded mismatch")
    for i in range(size):
        changed = bytearray(b)
        changed[i] ^= 1
        require(not valid(a, changed), "source mutation")
    for i, _, _ in fields:
        changed = bytearray(a)
        changed[i] ^= 1
        require(not valid(changed, b), "target mutation")
    for u, v in ((a[:-1], b), (a+b"0", b), (a, b[:-1]), (a, b+b"0")):
        require(not valid(u, v), "extent mutation")
    return size + len(fields) + 4


def imports(image):
    dyn = image.elf.get_section_by_name(".dynsym")
    slots = {r["r_offset"]: dyn.get_symbol(r["r_info_sym"]).name
             for r in image.elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_info_type"] == 7}
    plt = image.elf.get_section_by_name(".plt")
    entries = {}
    for off in range(0, plt["sh_size"], 16):
        addr = plt["sh_addr"]+off
        ins = image.read(addr, 6)
        if ins[:2] == b"\xff\x25":
            name = slots[m.dest(ins, addr, 2)]
            require(name not in entries, "ambiguous PLT")
            entries[name] = addr
    return entries


def contains(image, section, address, size):
    s = image.elf.get_section_by_name(section)
    require(s["sh_addr"] <= address < address+size <= s["sh_addr"]+s["sh_size"], section)
    if section == ".bss":
        require(s["sh_type"] == "SHT_NOBITS", "zero fill")


def frame(image, base, size, target, personality):
    if target == 0x5c812d0:
        return trees.unwind(image, base, size, 8, personality)[1]
    if target != 0x1680d00:
        return trees.unwind(image, base, size, 0, 0)[1]
    f = image.extent(base, size)
    cie, fde = (bytes.fromhex(f[key+"_hex"]) for key in ("cie", "fde"))
    slot = m.dest(cie, f["cie"], 19)-4
    require(image.relative[slot] == personality, "panic personality")
    lsda = image.read(f["lsda"], 13)
    require(lsda == bytes.fromhex("ff9b090104230a2f017f000000"), "panic LSDA")
    return cie[:19]+cie[23:], fde[12:17]+fde[21:], lsda


def jump_table(node, img, base, size, v, tab):
    u = 0x46d76c
    rels = {r["r_offset"]: r for r in img.elf.get_section_by_name(".rela.rodata").iter_relocations()}
    for image, va, table in ((node, 0x167e9d0, u), (img, base, v)):
        ins = {i.address for i in m.MD.disasm(image.read(va, size), va)}
        for k, arm in enumerate((0x42e, 0x399, 0x432, 0x399)):
            addr = table+4*k
            dst = table+struct.unpack("<i", image.read(addr, 4))[0]
            require(dst == va+arm and dst in ins, "formatter arm")
            if image is img:
                r = rels[addr]
                sym = tab.get_symbol(r["r_info_sym"])
                require(r["r_info_type"] == 2 and sym["st_info"]["type"] == "STT_SECTION" and
                        img.elf.get_section(sym["st_shndx"]).name == ".text" and
                        sym["st_value"]+r["r_addend"]-4*k == dst, "arm relocation")
    return u


def audit(node, img, rows, records):
    check_tls(node, img, rows)
    tab = img.elf.get_section_by_name(".symtab")
    names = {(s.name, s["st_value"]): s for s in tab.iter_symbols()}
    inventory = list(img.elf.get_section_by_name(".rela.text").iter_relocations())
    rels = {r["r_offset"]: r for r in inventory}
    require(len(inventory) == len(rels), "duplicate relocation")
    left, right = imports(node), imports(img)
    nf, sf = ({f["start"]: f["end"]-f["start"] for f in e.fdes} for e in (node, img))
    lines, verified, uses = [], set(), Counter()

    def function(u, v, name):
        s = names[name, v]
        require(s["st_info"]["type"] == "STT_FUNC" and nf[u] == sf[v] == s["st_size"], "callee")
        if name.startswith("_rjem") or name.startswith(("default_junk_", "ehooks_default_")):
            require(u-v == TEXT_DELTA, "jemalloc placement")
        contains(node, ".text", u, nf[u])
        contains(img, ".text", v, sf[v])
        verified.add((u, v, name))

    def pointers(u, v, size):
        def members(image, addr):
            return {k: image.relative[addr+k] for k in range(0, size, 8) if addr+k in image.relative}
        a, b = members(node, u), members(img, v)
        require(a.keys() == b.keys(), "pointer sites")
        return [(a[i], b[i]) for i in a]

    def object_ref(sym, u, v):
        name, size = sym.name, sym["st_size"]
        section = img.elf.get_section(sym["st_shndx"]).name
        require(section in (".bss", ".data", ".data.rel.ro", ".rodata"), "data section")
        if section == ".rodata":
            require(name in (".LC105", ".LC106"), "diagnostic")
            size = img.read(v, 96).index(b"\0")+1
        for image, addr in ((node, u), (img, v)):
            contains(image, section, addr, size)
        if section == ".bss":
            require(u-v == BSS_DELTA, "BSS displacement")
            if name in TABLES:
                require(TABLES[name] == (u, size), "size table")
                uses[name] += 1
            return
        require(node.read(u, size) == img.read(v, size), "data bytes")
        slots = pointers(u, v, size)
        if name == "_rjem_je_arena_config_default":
            require(slots == [(0x64df1a0, 0x12a3a0)], "hook base")
            a, b = slots[0]
            table = names["_rjem_je_ehooks_default_extent_hooks", b]
            require(table["st_size"] == 72 and node.read(a, 72) == img.read(b, 72), "hooks")
            roles = ["ehooks_default_" + role for role in
                     ("alloc", "dalloc", "destroy", "commit", "decommit", "purge_lazy", "purge_forced", "split")]
            roles.append("_rjem_je_ehooks_default_merge")
            for (l, r), role in zip(pointers(a, b, 72), roles, strict=True):
                function(l, r, role)
        elif name in ("_rjem_je_junk_alloc_callback", "_rjem_je_junk_free_callback"):
            (a, b), = slots
            function(a, b, "default_junk_alloc" if "alloc" in name else "default_junk_free")
        else:
            require(not slots, "unexpected pointer")

    got = img.elf.get_section_by_name(".got")
    got_slots = [(k, val) for k, val in img.relative.items()
                 if got["sh_addr"] <= k < got["sh_addr"]+got["sh_size"]]
    personality, = [v for n, v in names if n == "rust_eh_personality"]

    def payload(i, v):
        # Slots describe Display, take_box, get and as_str. Drop is nullable.
        u, size = {0x3a: (0x64c31c0, 32), 0x6c: (0x64c3188, 16)}[i]
        require(node.read(u, 56) == img.read(v, 56) and
                node.read(u, 24) == struct.pack("<QQQ", 0, size, 8), "payload layout")
        slots = {24: "Display3fmt", 32: "take_box", 40: "3get", 48: "as_str"}
        if size == 32:
            slots[0] = "drop_in_place"
        for image, va in ((node, u), (img, v)):
            require({k for k in range(0, 56, 8) if va+k in image.relative} == slots.keys(), "payload slots")
        expected = {16: [0x5ca75c0, 0x5ca6200, 0x5ca61e0, 0x5ca61f0],
                    32: [0x5c743a0, 0x5ca5f50, 0x5caa170, 0x5caa0d0, 0x5cad600]}
        require([node.relative[u+k] for k in sorted(slots)] == expected[size], "payload destinations")
        for off, role in sorted(slots.items()):
            a, b = node.relative[u+off], img.relative[v+off]
            n, = [name for name, addr in names if addr == b and role in name]
            function(a, b, n)
            equal = sum(p == q for p, q in zip(node.read(a, nf[a]), img.read(b, sf[b]), strict=True))
            lines.append(f"payload {u:#x} {v:#x} +{off} {a:#x} {b:#x} {equal}/{nf[a]} raw")
        return u

    def rust_ref(x, y, i, kind, sym, add):
        if x == 0x5c812d0 and i == 0x96:
            require(kind == 4 and sym.name == "_Unwind_Resume" and add == -4, "resume")
            return left[sym.name], right[sym.name]
        if kind == 4:
            require(sym["st_info"]["type"] == "STT_SECTION" and
                    img.elf.get_section(sym["st_shndx"]).name == ".text", "direct section")
            v = sym["st_value"]+add+4
            u, role = {0x167e9d0: (0x1686260, "write_prefix"),
                       0x5c78380: (0x5c812d0, "panic_handler"),
                       0x5c78370: (0x5c81140, "rust_oom")}[x]
            name, = [n for n, addr in names if addr == v and role in n]
            function(u, v, name)
            return u, v
        if kind == 9:
            if x in RUST:
                off, u, fn, tag = RUST[x]
                require(off == i, "GOT offset")
            else:
                u, fn, tag = MORE_SLOTS[x, i]
            v, = [k for k, val in got_slots if val == sym["st_value"]]
            require(add == -4 and tag in sym.name and node.relative[u] == fn, "Rust slot")
            function(fn, img.relative[v], sym.name)
            return u, v
        require(kind == 2, "Rust data")
        v = sym["st_value"] + add + 4
        if x == 0x1681020:
            u, idx = {0x6c: (0x455d90, 0), 0x74: (0x455ff0, 1), 0xf6: (0x455d90, 0),
                      0xfe: (0x455ff0, 1), 0x252: (0x451220, 2)}[i]
            require(sym.name == f".LCPI29_{idx}" and add == -4 and
                    node.read(u, 16) == img.read(v, 16), "count vector")
        elif x in (0x5c812d0, 0x1680e23):
            section = ".data.rel.ro" if x == 0x5c812d0 else ".rodata"
            require(sym["st_info"]["type"] == "STT_SECTION" and
                    img.elf.get_section(sym["st_shndx"]).name == section, "payload section")
            if x == 0x5c812d0:
                u = payload(i, v)
            else:
                u = 0x46e9ec
                msg = b"panic in a function that cannot unwind"
                require(node.read(u, len(msg)) == img.read(v, len(msg)) == msg, "panic message")
        elif x == 0x167e9d0:
            if i == 0x37d:
                require(sym["st_info"]["type"] == "STT_SECTION" and
                        img.elf.get_section(sym["st_shndx"]).name == ".rodata", "jump table section")
                u = jump_table(node, img, y, nf[x], v, tab)
            else:
                u, label = {0x122: (0x455d90, ".LCPI7_0"), 0x13c: (0x455ff0, ".LCPI7_1")}[i]
                require(sym.name == label and add == -4 and
                        node.read(u, 16) == img.read(v, 16), "formatter vector")
        elif (x, i) == (0x1689420, 20):
            u = 0x46ea12
            table = "".join(f"{k:02}" for k in range(100)).encode()
            require(add == -4 and sym["st_size"] == len(table) and
                    node.read(u, 200) == img.read(v, 200) == table, "digits")
        else:
            require((x, i) == (0x1680e40, 15) and sym["st_info"]["type"] == "STT_SECTION" and
                    img.elf.get_section(sym["st_shndx"]).name == ".data.rel.ro", "Location")
            u = 0x6407a38
            for image, addr in ((node, u), (img, v)):
                require(image.read(addr+8, 16) == struct.pack("<QII", 77, 233, 5) and
                        image.read(image.relative[addr], 77) ==
                        b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/panicking.rs",
                        "panic location")
        return u, v

    # Visit all nine direct dependencies before their successors.
    for x in sorted(LEAVES) + sorted(EXTRA.keys() | FOLLOW.keys()) + sorted(SECOND):
        rust = x in RUST or x in FOLLOW or x in SECOND
        if x in FOLLOW or x in SECOND:
            (y, name), = [(v, n) for u, v, n in verified if u == x]
            require((FOLLOW | SECOND)[x] in name, "Rust callee name")
        elif x in EXTRA:
            name = EXTRA[x]
            y, = [addr for n, addr in names if n == name]
        else:
            name, y = rows[x]["symbol"], rows[x]["linked"]
        function(x, y, name)
        size = nf[x]
        a, b = node.read(x, size), img.read(y, size)
        frames = [frame(node, x, size, x, 0x5cad7b0),
                  frame(img, y, size, x, personality)]
        require(frames[0] == frames[1], "CIE or FDE program")
        sites = {k-y for k in rels if y <= k < y+size}
        tls = {i for i in sites if rels[y+i]["r_info_type"] == 22}
        target, source = decode(a, x, tls), decode(b, y, tls)
        require(target.keys() == source.keys() == sites, "reference inventory")
        if x in rows:
            detail = rows[x]["separate_placement"]
            require(bytes.fromhex(detail["compiled_hex"]) == b and rows[x]["extent"] == size
                    and rows[x]["target_sha"] == digest(a), "profile bytes")
        if not rust:
            record = records[x]
            build, = record["builds"]
            require(record["end"] == x+size and record["sha256"] == digest(a) and
                    build["symbol"] == name, "placement")
            expect = {i: (t, n, u, d) for i, t, n, u, d in build["fields"]}
            require(len(expect) == len(build["fields"]) and expect.keys() == sites, "placement fields")

        fields, labels = [], []
        for i in sorted(sites):
            rel = rels[y+i]
            kind, add = rel["r_info_type"], rel["r_addend"]
            sym = tab.get_symbol(rel["r_info_sym"])
            v = sym["st_value"]
            op, actual, tail = target[i]
            verb, linked, end = source[i]
            require((op, tail) == (verb, end), "operand shape")
            if rust:
                u, v = rust_ref(x, y, i, kind, sym, add)
                expected = "call" if kind in (4, 9) else "lea"
                if i in (0x122, 0x13c) or x == 0x1681020:
                    expected = "movdqa"
                require(tail == -4 and op == expected, "Rust operand")
                symbol = sym.name or img.elf.get_section(sym["st_shndx"]).name
            else:
                t, symbol, u, d = expect[i]
                require((kind, tail) == (t, d), "placed type/addend")
                if symbol.startswith(".text."):
                    require(kind == 2 and sym["st_info"]["type"] == "STT_SECTION" and
                            img.elf.get_section(sym["st_shndx"]).name == ".text", "local text")
                    v += add - d
                    function(u, v, symbol[6:])
                    require(u-v == TEXT_DELTA, "local text placement")
                else:
                    require(sym.name == symbol and add == d, "symbol/addend")
                    if kind == 22:
                        require((symbol, u, v) == ("_rjem_je_tsd_tls", -0x10a8, 0x20), "TLS binding")
                        v = -0xa78
                    elif kind == 4:
                        require(op in ("call", "jmp"), "PLT32 branch")
                        if sym["st_shndx"] == "SHN_UNDEF":
                            require(left[symbol] == u, "PLT name")
                            v = right[symbol]
                        else:
                            function(u, v, symbol)
                    else:
                        require(kind == 2 or (kind == 42 and op == "lea"), "data relocation")
                        object_ref(sym, u, v)
            require((actual, linked) == (u, v), f"destinations {x:x}+{i:x}")
            fields.append((i, u, v) if kind == 22 else
                          (i, u+tail-x-i, v+tail-y-i))
            labels.append(f"{i:x} {kind} {symbol} {u:#x} {v:#x} {tail}")
        rejected = controls(a, b, fields)
        equal = sum(p == q for p, q in zip(a, b, strict=True))
        lines.append(f"{x:#x} {y:#x} {name} {equal}/{size} raw {size-4*len(fields)} outside "
                     f"{len(fields)} fields {rejected} rejected frame programs equal")
        lines.append(f"sha256 {digest(a)} {digest(b)}")
        diffs = ",".join(f"{i:x}" for i in range(size) if a[i] != b[i])
        lines.append("raw differences " + (diffs or "none"))
        lines.extend(labels)
    require(len({u for u, _, _ in verified}) == len(verified) == len({v for _, v, _ in verified}),
            "endpoint alias")
    lines.append(f"functions including endpoints {len(verified)} tables {sorted(uses.items())}")
    lines.extend(f"function {u:#x} {v:#x} {nf[u]} {name}" for u, v, name in sorted(verified))
    return lines


def run(root):
    node = m.Image(m.ROOT/"artifacts/node/115/hl-node")
    require(digest(node.data) == trees.SHA, "node")
    require(digest(PLACEMENT.read_bytes()) ==
            "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0", "placement pin")
    jem = json.loads(PLACEMENT.read_bytes())
    doc = json.loads((HERE/"edges.json").read_bytes())
    require(jem["target_sha256"] == doc["target_sha256"] == trees.SHA, "inputs")
    records = {r["start"]: r for r in jem["records"]}
    rows = {r["target"]: r for r in doc["profile"]["rows"] if r["target"] in LEAVES}
    results = []
    for side in ("first", "second"):
        img = m.Image(root/side/"profile")
        require(digest(img.elf.get_section_by_name(".text").data()) == doc["profile"]["text"], "profile")
        results.append(audit(node, img, rows, records))
    require(results[0] == results[1], "repeat")
    print("RE-001 #3914 node #115", trees.SHA, "two builds", doc["profile"]["text"])
    print("field offset(hex) type symbol target probe field_minus_end")
    print(*results[0], sep="\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: leaves.py ROOT", file=sys.stderr)
        raise SystemExit(2)
    run(Path(sys.argv[1]))
