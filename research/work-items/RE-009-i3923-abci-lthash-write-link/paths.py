"""Static comparison of typed updates and exceptional paths. Never run the ELFs."""
from pathlib import Path
import io
import json
import struct
import sys

from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from build import HERE, revm, require, sha, u
from revm import h, SHA

# Caller, symbol, read, encode, store, key, serialization, lookup and record.
ROWS = [
    (0x3c28d80, "change", 0x3d48970, 0x3c29090, 0x3d49a60, 0x3d48020, 0x38c3e70, 0x3704e80, 0x452a200),
    (0x3c28a90, "change_code", 0x3d48830, 0x3c29210, 0x3d48af0, 0x3d47ec0, 0x3916360, 0x3704880, 0x452a3e0),
    (0x3c287d0, "update", 0x3d48700, 0x3c29370, 0x3d49270, 0x3d47d20, 0x43c43a0, 0x3704210, 0x452a5c0),
]
CONCAT, DROP, WRITE = 0x3d9e820, 0x3d54580, 0x3d5eba0
SLOTS = {
    0x64e7390: ("rocksdb_writebatch_create", 0x5d34a00),
    0x64e7398: ("rocksdb_writebatch_put", 0x5d34a50),
    0x64e6f80: ("rocksdb_writebatch_destroy", 0x5d3a910),
    0x64df4a0: ("sdallocx", 0x635de30),
}


class Link:
    def __init__(self, p):
        self.data = (p/"linked").read_bytes()
        self.elf = elf = ELFFile(io.BytesIO(self.data))
        self.sections, idx = revm.unwind_index(self.data)
        self.index = {(v["start"], v["fde"]) for v in idx}
        _, frames = revm.eh_frame_records(self.data, self.sections)
        self.fdes = {v["start"]: v for v in frames}
        self.symbols = elf.get_section_by_name(".symtab")
        self.names = {s["st_value"]: s.name for s in self.symbols.iter_symbols()
                      if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"}
        dyn = elf.get_section_by_name(".dynsym")
        self.imports = {r["r_offset"]: dyn.get_symbol(r["r_info_sym"]).name
                        for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                        if r["r_info_type"] == 6 and not r["r_addend"]}
        objs = [o for key in ("linked", "rocksdb", "revm_bytecode", "blake3")
                for o in p.glob("linked."+key+"*.rcgu.o")]
        self.funcs = h.functions(objs, "", strict=False)

    def read(self, a, n):
        s, = [s for s in self.sections if s["flags"] & 2 and s["type"] != 8 and
              s["address"] <= a and a+n <= s["address"]+s["size"]]
        i = s["offset"]+a-s["address"]
        return self.data[i:i+n]

    def body(self, a):
        f = self.fdes[a]
        sym, = [v for v in self.symbols.get_symbol_by_name(self.names[a]) if v["st_value"] == a]
        require((a, f["fde"]) in self.index and f["end"]-a == sym["st_size"], "linked extent")
        return self.read(a, sym["st_size"])


def sites(data):
    # Omitted LPStart and type table, ULEB call-site encoding.
    require(data[:3] == b"\xff\xff\x01" and data[3] < 128 and len(data) == 4+data[3], "LSDA header")
    pos = 4

    def number():
        nonlocal pos
        x = 0
        for shift in range(0, 35, 7):
            require(pos < len(data), "short ULEB")
            b = data[pos]
            pos += 1
            x |= (b & 127) << shift
            if b < 128:
                return x
        raise ValueError("oversize ULEB")

    result = []
    while pos < len(data):
        start, length, pad, action = number(), number(), number(), number()
        require(length and (not result or result[-1][1] <= start) and not action, "site order/action")
        result.append((start, start+length, pad))
    require(len(result) == 14, "site count")
    return result


def calls(t, image, start):
    code = image.body(start)
    ins = {i.address: i for i in t.disassemble(start, code)}
    result = {}
    for pc, i in ins.items():
        if i.mnemonic != "call":
            continue
        op = i.operands[0]
        if op.type == X86_OP_IMM:
            target = op.imm
        elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            target = pc+i.size+op.mem.disp
        else:
            target = i.op_str
        result[pc] = target
    return ins, result


def unwind(t, image, start):
    addr = image.fdes[start]["lsda"]
    raw = image.read(addr, 4+image.read(addr, 4)[3])
    ins, dest = calls(t, image, start)
    rows = []
    for lo, hi, pad in sites(raw):
        a, b = start+lo, start+hi
        require(a in ins and (b in ins or b == image.fdes[start]["end"]), "site boundary")
        group = [(pc, d) for pc, d in dest.items() if a <= pc < b]
        rows.append((a, b, start+pad if pad else 0, group))
    return raw, ins, dest, rows


def resume(image, a):
    data = image.read(a, 6)
    require(data[:2] == b"\xff\x25", "resume PLT")
    slot = a+6+struct.unpack_from("<i", data, 2)[0]
    elf = image.elf if isinstance(image, Link) else ELFFile(io.BytesIO(image.data))
    r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
    require(r["r_info_type"] == 7 and
            elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume",
            "resume symbol")
    return slot


def check_store(t, image, start, row):
    raw, ins, dest, rows = unwind(t, image, start)
    _, _, _, _, store, _, ser, state, record = row
    native = image is t
    tag = {ROWS[0][4]: "acct", ROWS[1][4]: "code", ROWS[2][4]: "slot"}[store]
    aliases = {CONCAT: "concat", DROP: "pair", WRITE: "write", ser: "serialize", state: "state",
               record: "record", 0x64e0990: "prepare", 0x63f0a50: "resume", 0x3d57fc0: "error"}
    for slot, (name, addr) in SLOTS.items():
        require(t.relative[slot] == addr, "native slot")
        aliases[slot] = name
    if not native:
        aliases = {}
        for d in set(dest.values()):
            name = image.names.get(d, "")
            if d in image.imports:
                name = image.imports[d]
                aliases[d] = {tag+"_record": "record", tag+"_state": "state"}.get(name, name)
            for pattern, key in [("6concat17h", "concat"), ("67drop_in_place", "pair"),
                                 ("$GT$5write17h", "write"), ("9serialize17h", "serialize"),
                                 ("101drop_in_place$LT$core..result..Result", "error")]:
                if pattern in name:
                    aliases[d] = key
        aliases[dest[max(dest)]] = "resume"
    addresses = {}
    for pc, d in dest.items():
        if d in aliases:
            addresses.setdefault(aliases[d], []).append(pc)
    require(len(addresses["resume"]) == 2 and len({dest[i] for i in addresses["resume"]}) == 1,
            "resume count")
    plt = resume(image, dest[addresses["resume"][0]])
    pads = {pc: pad for _, _, pad, group in rows for pc, _ in group}
    free = "sdallocx"
    destroy = "rocksdb_writebatch_destroy"

    def walk(pc, seen=()):
        require(pc in ins and pc not in seen, "landing graph")
        i = ins[pc]
        nxt, seen = pc+i.size, seen+(pc,)
        if i.mnemonic == "call":
            key = aliases[dest[pc]]
            if key == "resume":
                return [("resume",)]
            require(key in (free, destroy, "pair"), "unexpected cleanup")
            return [(key,)+path for path in walk(nxt, seen)]
        if i.mnemonic in ("je", "jmp"):
            branch = walk(i.operands[0].imm, seen)
            return branch if i.mnemonic == "jmp" else branch+walk(nxt, seen)
        require(i.mnemonic in ("mov", "lea", "test", "xor", "cmp"), i.mnemonic)
        return walk(nxt, seen)

    end = (destroy, "resume")
    one = (free,)+end
    two = {(free,)+one, one}
    expected = {"state": {end}, "concat": {("pair",)+one}, "prepare": two, "record": two,
                "serialize": two | {(free, free)+one}, "error": two}
    paths = {}
    for key, goal in expected.items():
        require(len(addresses[key]) == (2 if key in ("concat", "serialize") else 1), key)
        for pc in addresses[key]:
            actual = walk(pads[pc])
            require(set(actual) == goal, (key, hex(pc), actual))
            paths[hex(pc)] = dict(name=key, pad=pads[pc], paths=actual)
    require(len(addresses["write"]) == 1 and pads[addresses["write"][0]] == 0, "write protected")
    for name, count in [("rocksdb_writebatch_create", 1), ("rocksdb_writebatch_put", 1), (destroy, 3)]:
        require(len(addresses[name]) == count and not any(pads.get(i) for i in addresses[name]), name)
    require(len(addresses["pair"]) == (2 if native and tag == "slot" else 1), "pair sites")
    # Exchange two valid landing addresses. Neither may pass the other contract.
    for key, other in (("concat", "state"), ("state", "concat")):
        require(set(walk(pads[addresses[other][0]])) != expected[key], "exchanged pads")
    return dict(lsda_hex=raw.hex(), sites=rows, calls=list(dest.items()), selected=addresses, paths=paths,
                resume_slot=plt)


def near(buf, start, off):
    require(buf[off-1] == 0xe8 and off+4 <= len(buf), "call rel32")
    return start+off+4+struct.unpack_from("<i", buf, off)[0]


def shifted(buf, off):
    return buf[:off]+bytes([buf[off] ^ 1])+buf[off+1:]


def compare(t, node, folder, variant):
    link = Link(folder)
    build = json.loads((folder/"build.json").read_bytes())
    expected = (HERE/"linked.rs").read_bytes()
    if variant:
        import optional
        expected = optional.source().encode()
        require(build["base_link"] == sha((folder.parent/"linked").read_bytes()), "base link")
    require(build["inputs"]["linked.rs"] == sha(expected) == sha((folder/"linked.rs").read_bytes()), "input")
    rows, misses, stores, edges = {}, {}, {}, []
    mapped = {}
    for caller, name, reader, entry, store, key, ser, state, record in ROWS:
        root, = link.symbols.get_symbol_by_name(name)
        mapped[caller] = root["st_value"]

    def inspect(va, addr):
        want, got = t.body(va), link.body(addr)
        require(want == node.body(va), "node FDE")
        fn, = [f for f in link.funcs if f.name == link.names[addr] and len(f.body) == len(got)
               and h.byte_progress.compare(f.body, got, f.relocations)["relocation_qualified"]]
        fields = [dict(f, section_name=fn.obj.secs[f["section"]]["name"]) for f in fn.fields]
        raw = dict(start=va, linked_va=addr, symbol=fn.name, source_hex=fn.body.hex(), target_hex=want.hex(),
                   linked_hex=got.hex(), target_fde=t.fdes[va], linked_fde=link.fdes[addr], fields=fields)
        if len(want) != len(got):
            misses[hex(va)] = raw
            return
        m = h.match(node, va, fn)
        require(m and m["consistent"], hex(va))
        for b in m["bindings"]:
            off = b["offset"]
            target = addr+off+4+struct.unpack_from("<i", got, off)[0]
            b["linked_operand"] = target
            if "literal" in b:
                literal = bytes.fromhex(b["literal"])
                require(link.read(target, len(literal)) == literal, "linked literal")
            if "slot" in b and b["symbol"] in link.imports.values():
                require(link.imports[target] == b["symbol"] and
                        link.imports.get(target+1) != b["symbol"], "named import")
                b["linked_import"] = link.imports[target]
        require(not h.byte_progress.compare(fn.body, shifted(want, 0), fn.relocations)["relocation_qualified"],
                "opcode control")
        if t.fdes[va]["lsda"] is not None:
            obj = ELFFile(io.BytesIO(fn.obj.data))
            m["lsda_hex"] = obj.get_section_by_name(".gcc_except_table."+fn.name).data().hex()
        if va == 0x3c28a90:
            m["location"] = revm.location(node, fn, m, 0x6478270)
        rows[hex(va)] = dict(m, **raw)

    def follow(va, targets):
        row = rows[hex(va)]
        addr = row["linked_va"]
        got, want = link.body(addr), t.body(va)
        selected = [b for b in row["bindings"] if b["kind"] == 4 and int(b["node"], 16) in targets]
        require([int(b["node"], 16) for b in selected] == targets, "edge order")
        for binding, x in zip(selected, targets, strict=True):
            off = binding["offset"]
            y = near(got, addr, off)
            require(near(want, va, off) == x and link.names[y] == binding["symbol"].removeprefix(".text."),
                    "direct destination")
            require(near(shifted(got, off), addr, off) != y and near(shifted(want, off), va, off) != x,
                    "redirect")
            require(mapped.setdefault(x, y) == y, "split destination")
            edges.append([va+off-1, x, addr+off-1, y])

    for item in ROWS:
        caller, name, reader, entry, store, key, ser, state, record = item
        inspect(caller, mapped[caller])
        follow(caller, [reader, entry, revm.c.XOF, entry, revm.c.XOF, store])
        inspect(reader, mapped[reader])
        follow(reader, [key, CONCAT, 0x3d5e960, DROP])
        inspect(key, mapped[key])
        follow(key, [CONCAT, DROP])
        inspect(entry, mapped[entry])
        follow(entry, [CONCAT, 0x3d102b0])
        addr = mapped[store]
        inspect(store, addr)
        require(hex(store) in misses, "revisit store extent")
        a, b = check_store(t, t, store, item), check_store(t, link, addr, item)
        for result in (a, b):
            raw = bytes.fromhex(result["lsda_hex"])
            for bad in (raw[:-1], shifted(raw, 2), shifted(raw, len(raw)-1)):
                try:
                    sites(bad)
                except ValueError:
                    continue
                raise ValueError("LSDA control")
        for label, va in [("concat", CONCAT), ("pair", DROP), ("write", WRITE), ("serialize", ser)]:
            targets = []
            for image, start, result in [(t, store, a), (link, addr, b)]:
                body = image.body(start)
                calls_to = set()
                for pc in result["selected"][label]:
                    off = pc-start+1
                    d = near(body, start, off)
                    require(near(shifted(body, off), start, off) != d, "callee control")
                    if image is link:
                        f, = [f for f in misses[hex(store)]["fields"] if f["offset"] == off]
                        symbol = f["symbol"] or f["section_name"].removeprefix(".text.")
                        require(f["kind"] == 4 and f["addend"] == -4 and symbol == link.names[d],
                                "store object destination")
                    calls_to.add(d)
                target, = calls_to
                targets.append(target)
            x, y = targets
            require(x == va and mapped.setdefault(x, y) == y, "store helper")
        stores[hex(store)] = dict(target=a, linked=b)

    for va in [CONCAT, DROP, 0x3d102b0, revm.c.XOF, WRITE, 0x3d5e960, *[r[6] for r in ROWS]]:
        inspect(va, mapped[va])
    require(len(rows) == 16+variant and len(misses) == 8-variant and len(edges) == 42, "scope")
    if variant:
        write = rows[hex(WRITE)]
        required = {"rocksdb_writeoptions_create": 0x5d34d60, "rocksdb_write": 0x5d34410,
                    "rocksdb_writeoptions_destroy": 0x5d34da0}
        for name, dest in required.items():
            fields = [b for b in write["bindings"] if b.get("linked_import") == name]
            require(fields and all(t.relative[int(b["slot"], 16)] == dest for b in fields), name)
        # The panic message and Location stay behind distinct PC32 operands.
        literal, location = [b for b in write["bindings"] if b["kind"] == 2]
        require(literal["node"] == "0x94440f" and location["node"] == "0x64c0f18", "write data")
        require(t.read(0x94440f, 38) == link.read(literal["linked_operand"], 38), "message")
        rel = {r["r_offset"]: r["r_addend"] for r in link.elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
        for img, a, mapping in [(t, 0x64c0f18, t.relative), (link, location["linked_operand"], rel)]:
            n, line, col = struct.unpack("<QII", img.read(a+8, 16))
            require((line, col) == (3195, 9) and img.read(mapping[a], n).endswith(b"/src/db_options.rs"),
                    "write Location")
    revm.frames(t, link.elf, rows, link.data)
    return dict(target=SHA, build=build, linked_sha256=sha(link.data), rows=rows, unequal=misses,
                direct=edges, stores=stores)


if __name__ == "__main__":
    t, node = u.Target(), h.Node()
    a, b = map(Path, sys.argv[1:3])
    require(a.resolve() != b.resolve(), "two build directories")
    variant = "--optional" in sys.argv[3:]
    if variant:
        a, b = a/"optional", b/"optional"
    report = compare(t, node, a, variant)
    require(report == compare(t, node, b, variant), "link drift")
    print("RE-009 #3923 abci", SHA, "link", report["linked_sha256"])
    print("VA  linked  bytes  raw  outside RELA  LSDA")
    for v in report["rows"].values():
        m = v["comparison"]
        print(hex(v["start"]), hex(v["linked_va"]), m["bytes"], m["raw_equal_bytes"],
              m["equal_non_relocation_bytes"], len(v.get("lsda_hex", ""))//2)
    print(sum("linked_import" in b for v in report["rows"].values() for b in v["bindings"]),
          "named imports")
    print("unmatched VA linked native probe")
    for v in report["unequal"].values():
        print(hex(v["start"]), hex(v["linked_va"]), len(v["target_hex"])//2, len(v["linked_hex"])//2)
    print(len(report["direct"]), "direct call pairs")
    for store, images in report["stores"].items():
        for kind, result in images.items():
            print(store, kind, "LSDA", len(result["lsda_hex"])//2, "sites", len(result["sites"]))
            for pc, data in result["paths"].items():
                print(pc, data["name"], hex(data["pad"]), len(data["paths"]), "paths")
    print("PASS two links, entry mutations, rel32 edits, exchanged pads, short/header/action LSDA controls")
    path = HERE/("optional.json" if variant else "records.json")
    data = json.dumps(report, indent=1, sort_keys=True)+"\n"
    if "--save" in sys.argv[3:]:
        path.write_text(data)
    require(path.read_text() == data, "record drift")
