"""RE-009. Bind core default-family open and option lifetimes to node #115."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"RE-009-node115-core-hub"))
from verify_core import (ALLOC, FREE, Fixture, Image, Object, PANIC, SHA256, UNWIND, at,
                         compare, destination, extent, import_name, load_image,
                         relative, require, sha, signed)

CORE, SECOND = 0x57c6530, 0x5828160
RAW, OPTIONS, VECTOR, ITEM = 0x5828940, 0x5b9ae60, 0x57e55a0, 0x5b23500
CAP = (0x64df498, 0x141e264, "handle_error")
DESTROY = (0x64e4fb8, 0x5d35930, "rocksdb_options_destroy")
RELEASE = (0x5b21a70, None, "OptionsMustOutliveDB")
ROLES = {
    RAW: ("vendored-crates", "rocksdb 0.21.0 core default-family open and native error conversion"),
    OPTIONS: ("rust-alloc", "Collect core database options retained by the native handle"),
    VECTOR: ("rust-core", "Release the core column family descriptor vector"),
    ITEM: ("rust-core", "Release one core column family descriptor during unwind"),
}
FIELDS = {
    RAW: {
        48: (0x64e6f90, 0x5d33cb0, "rocksdb_open"), 66: (0x64df698, "import", "strlen"),
        83: (0x64df640, 0x141ca00, "from_utf8_lossy"), 111: CAP, 155: ALLOC,
        178: (0x64df508, "import", "memcpy"), 206: (0x64e20d8, "import", "free"), 234: CAP,
    },
    OPTIONS: {
        96: CAP, 122: ALLOC, 541: (0x5963a10, None, "do_reserve_and_handle"),
        590: RELEASE, 600: (0x5b26910, None, "OptionsMustOutliveDB"), 608: PANIC,
        625: RELEASE, 633: UNWIND, 639: PANIC,
    },
    VECTOR: {
        28: DESTROY, 35: FREE, 65: RELEASE, 131: FREE, 174: (ITEM, None, "ColumnFamilyDescriptor"),
        203: FREE, 211: UNWIND, 217: PANIC,
    },
    ITEM: {21: FREE, 31: DESTROY, 40: RELEASE},
}
# Calls are indexed at the opcode in the node and at the relocation field in the objects.
CALLERS = {
    CORE: (2948, "OwnedHome4open", 1135, 551, 4719, {
        OPTIONS: (0x57c683b, 353), RAW: (0x57c69b4, 1330), VECTOR: (0x57c701a, 767),
    }),
    SECOND: (1632, "core_open6reopen", 16, 12, 4753, {
        OPTIONS: (0x5828228, 341), RAW: (0x5828483, 1330), VECTOR: (0x58287a7, 767),
    }),
}


class CoreOpen(Fixture):
    def __init__(self, binary):
        self.img = Image(binary.read_bytes())
        self.names = {}
        for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
            if len(line.split()) == 4:
                addr, size, _, name = line.split()
                self.names.setdefault(int(addr, 16), {})[name] = int(size, 16)
        deps = binary.parent/"deps"
        stem, = [p.name for p in deps.glob("core_open-????????????????") if p.samefile(binary)]
        self.objects = []
        for path in sorted(deps.glob(stem+".*core_open*.rcgu.o")):
            buf = path.read_bytes()
            if buf.startswith(b"\x7fELF"):
                self.objects.append(Object(buf))

    def child(self, addr, off, tag):
        obj, sec, _, code, _ = self.function(addr)
        edge, = [e for e in obj.edges(sec) if e[0] == off]
        label = edge[3][0].removeprefix(".text.")
        require(edge[1:3] == (4, -4) and tag in label and code[off-1] in (0xe8, 0xe9)
                and code[off:off+4] == bytes(4), "caller relocation")
        child = destination(self.img, addr, off)
        require(label in self.names[child], "linked child")
        return child

    def record(self, addr):
        _, _, symbol, code, rels = self.function(addr)
        return dict(symbol=symbol, source_hex=code.hex(), relocations=rels)


def unique(live, key, addr):
    require(live.setdefault(key, addr) == addr, f"shared target {key:#x}")


def check(code, raw, start, rels):
    result = compare(code, raw, rels)
    require(result["relocation_qualified"], f"unmasked difference {start:#x}")
    for off, (target, _, _) in FIELDS[start].items():
        require(start+off+4+signed(raw, off) == target, f"redirected {start:#x}+{off}")
    return result


def build(binary):
    node, fx = load_image(), CoreOpen(binary)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    live, callers, rows, bodies = {}, [], [], bytearray()
    for base, (size, name, length, off, cf_size, children) in CALLERS.items():
        raw = extent(node, base)
        ops = {i.address: i for i in md.disasm(raw, base)}
        require(len(raw) == size == sum(i.size for i in ops.values()), "caller extent")
        addr, = [a for a, group in fx.names.items() if any(
            name in sym and n == length for sym, n in group.items())]
        cf = fx.child(addr, off, "7open_cf")
        require(len(extent(fx.img, cf)) == cf_size, "outlined collector")
        if base == CORE:
            require(relative(node, 0x57c65df, b"\xe8") == 0x5a007c0 and
                    ops[0x57c661b].op_str == "edi, 0x4000", "core guard and cache default")
        else:
            require(ops[0x5828177].op_str == "r13, qword ptr [rdx + 8]" and
                    ops[0x582817b].op_str == "r12, qword ptr [rdx + 0x10]", "borrowed path")
        calls = []
        for child, (site, field) in children.items():
            require(ops[site].mnemonic == "call" and relative(node, site, b"\xe8") == child,
                    "target caller")
            tag = {RAW: "8open_raw", OPTIONS: "9from_iter", VECTOR: "ColumnFamilyDescriptor"}[child]
            unique(live, child, fx.child(cf, field, tag))
            calls.append(dict(site=site, start=child, outlined_field=field))
        callers.append(dict(start=base, end=base+size, target_sha256=sha(raw), target_hex=raw.hex(),
                            source=fx.record(addr), outlined_field=off, outlined=fx.record(cf),
                            calls=calls))
    for start, expected in FIELDS.items():
        va = live[start]
        raw = extent(node, start)
        ops = list(md.disasm(raw, start))
        require(sum(i.size for i in ops) == len(raw), "full decode")
        obj, sec, symbol, code, rels = fx.function(va)
        require(code == obj.data[sec] and [r["offset"] for r in rels] == list(expected), "fields")
        refs = []
        for field, (o, k, add, (label, _, _)) in zip(rels, obj.edges(sec), strict=True):
            target, resolved, tag = expected[o]
            require(field == dict(offset=o, kind=k, addend=add) and add == -4 and tag in label
                    and k == (4 if resolved is None else 9) and code[o:o+4] == bytes(4), "binding")
            op, = [i for i in ops if i.address+i.size == start+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand size")
            ld = destination(fx.img, va, o)
            if target == UNWIND[0]:
                for image, stub in ((node, target), (fx.img, ld)):
                    require(import_name(image, relative(image, stub, b"\xff\x25"), True) == tag, "PLT")
            elif resolved == "import":
                require(import_name(node, target) == import_name(fx.img, ld) == label == tag, "import")
            else:
                if k == 9:
                    require(node.relative()[target] == resolved, "target GOT")
                    ld = fx.img.relative()[ld]
                else:
                    unique(live, target, ld)
                require(label.removeprefix(".text.") in fx.names[ld], f"linked symbol {label}")
            refs.append(dict(offset=o, symbol=label, destination=target, resolved=resolved))
        result = check(code, raw, start, rels)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                check(code, changed, start, rels)
            except ValueError:
                continue
            raise ValueError(f"accepted mutation {start+i:#x}")
        kind, role = ROLES[start]
        rows.append(dict(start=start, end=start+len(raw), kind=kind, role=role, symbol=symbol,
                         target_body_sha256=sha(raw), target_hex=raw.hex(), source_offset=len(bodies),
                         source_body_sha256=sha(code), relocations=rels, references=refs, comparison=result))
        bodies.extend(code)
    supporting = {}
    for addr in (0x5963a10, 0x5b21a70, 0x5b26910):
        data = fx.record(live[addr])
        code, raw = bytes.fromhex(data["source_hex"]), extent(node, addr)
        require(len(code) == len(raw), f"helper size {addr:#x}")
        result = compare(code, raw, data["relocations"])
        require(result["relocation_qualified"], f"helper mismatch {addr:#x}")
        supporting[hex(addr)] = dict(data, target_hex=raw.hex(), comparison=result)
    return dict(target_sha256=SHA256, callers=callers, supporting=supporting, records=rows), bodies.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = build(args.binary)
    for filename, value in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
    print("Two unequal callers, six direct node calls, three additional helpers rechecked")
