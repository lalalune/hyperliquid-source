"""RE-010 #3920. Trace the copied-byte seed through its error return."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
HIGH = runpy.run_path(str(ITEMS/"RE-010-dex-hip3-visitor/census.py"))
sys.path.insert(0, str(ITEMS/"RE-010-dex-cap-tree"))
from tree import ELFFile, bp, digest, eh_frame_records, literal, read, relas, require, unwind

SEED, U8, ERROR, DROP = 0x4e17580, 0x549df20, 0x4892290, 0x4df44d0
SITES = {
    SEED: {91: U8, 205: 0x64df508, 216: 0x64df480, 243: 0x64df508,
           271: 0x64df490, 280: 0x649cef8, 286: 0x64df520, 302: DROP,
           310: 0x63f0a50, 316: 0x64df4c0},
    U8: {39: 0x64a8db8, 61: 0x64dfed0, 83: 0x57a6f70, 95: 0x44f07a, 105: ERROR},
    ERROR: {31: 0x64df6e8, 50: 0x64df480, 73: 0x64df508, 150: 0x64df498},
    0x5616770: {14: 0x7d06df},
    DROP: {28: 0x64df4a0, 49: 0x64df4a0, 141: 0x64df4a0, 183: 0x51db960,
           228: 0x524cbb0, 240: 0x5859b30, 273: 0x64df4a0, 310: 0x64df4a0,
           318: 0x63f0a50, 333: 0x4dfe280, 341: 0x63f0a50, 347: 0x64df4c0},
}
GOT = {**HIGH["GOT"], 0x64df480: (0x6355830, "_rjem_malloc"),
       0x64df490: (0x141e251, "handle_alloc_error"), 0x64dfed0: (0x5c4f380, "Unexpected"),
       0x64df6e8: (0x141e3a0, "format_inner"), 0x64df498: (0x141e264, "handle_error")}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def transfer(buf):
    # Each byte of the error is an independent label, including padding.
    # The caller's result storage is disjoint from these local spills.
    memory = {"rsp": {0x30+i: i for i in range(32)}, "r14": {}}
    regs = {"r14": tuple(range(100, 108))}
    writes = []
    for start, end in ((0x68, 0x8c), (0x90, 0xb4)):
        pc = start
        for ins in MD.disasm(buf[start:end], start):
            require(ins.address == pc and ins.mnemonic in ("mov", "movzx", "movups", "movaps"),
                    "unexpected instruction")
            pc += ins.size
            dst, src = ins.operands

            def operand(op):
                if op.type == X86_OP_REG:
                    name = ins.reg_name(op.reg)
                    return regs, {"al": "eax"}.get(name, name)
                require(op.type == X86_OP_MEM and not op.mem.index and not op.mem.segment, "address")
                return memory[ins.reg_name(op.mem.base)], op.mem.disp

            bank, key = operand(src)
            if bank is regs:
                vals = bank[key][:src.size]
            else:
                require(bank is memory["rsp"], "load address")
                vals = tuple(bank[key+j] for j in range(src.size))
            require(len(vals) == dst.size or (ins.mnemonic == "movzx" and len(vals) == 1), "width")
            bank, key = operand(dst)
            if bank is regs:
                require(key in ("eax", "ecx", "edx", "rbx", "xmm0", "rdi"), "destination")
                bank[key] = vals + (-1,)*(dst.size-len(vals))
            else:
                require((bank is memory["rsp"] and 8 <= key < key+dst.size <= 32)
                        or (bank is memory["r14"] and 0 <= key < key+dst.size <= 32), "store")
                if bank is memory["r14"]:
                    writes.append([key, dst.size])
                for j, value in enumerate(vals):
                    bank[key+j] = value
        require(pc == end, "partial decode")
    require(regs["rdi"] == regs["r14"] and memory["r14"] == dict(enumerate(range(32))),
            "incorrect return")
    return writes


def paths(b, u, e):
    # Normal returns only. An aligned arguments pointer selects format_inner.
    require(u[5:12].hex() == "4889fb400fb6c6" and u[22:26].hex() == "4883c708"
            and u[99:104].hex() == "488d542418" and u[109:125].hex() == "48b800000000000000804889034889d8",
            "U8 sentinel")
    require(e[11:23].hex() == "4989d64889fb41f6c601750e" and e[35:37].hex() == "eb3e"
            and e[99:128].hex() == "488b44241048894318488b042448894308488b44240848894310c60306",
            "custom error")
    require(b[0xa:0x23].hex() == "488b064885c07406483b4608751948c7470800000000c60709"
            and b[0x31:0x46].hex() == "488d480148890e488b4e104883f9ff0f84cf000000"
            and b[0x46:0x53].hex() == "4989fe48ffc10fb60048894e10", "iterator checks")
    require(b[0x53:0x5a].hex() == "488d7c242889c6" and b[0x5f:0x68].hex() == "31c0483b4424287151"
            and b[0x8c:0x90].hex() == "3c097467" and b[0xb4:0xb9].hex() == "e96affffff"
            and b[0x23:0x26].hex() == "4889f8", "error route")
    return transfer(b)


def iterators(dest, elf, frames, relative, target, constructor=False):
    deps = dest/"release/deps"
    out = dest/("hip3_constructor" if constructor else "hip3_drop")
    out.mkdir(exist_ok=True)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
           "-Ccodegen-units=3", "-Cllvm-args=-threads=3", "-Csymbol-mangling-version=v0",
           "--emit=obj", "--crate-type=lib", "--out-dir", str(out), "-L", f"dependency={deps}"]
    for name in ("alt_state_decode", "tikv_jemallocator"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        cmd.extend(["--extern", f"{name}={lib}"])
    subprocess.run(cmd+["--crate-name", "hip3_drop", str(HERE/("constructor.rs" if constructor else "drop.rs"))], check=True)
    funcs = {}
    for p in sorted(out.glob("*.rcgu.o")):
        o = ELFFile(io.BytesIO(p.read_bytes()))
        for y in o.get_section_by_name(".symtab").iter_symbols():
            if isinstance(y["st_shndx"], int) and y["st_info"]["type"] == "STT_FUNC":
                funcs[y.name] = o, o.get_section(y["st_shndx"]), y

    scalar, user, actions = 0x51db960, 0x51dc470, 0x51e4170
    entries = {scalar: ("IntoIterjyE",), user: ("4User", "SetValZST"),
               actions: ("Hip3DeployAction", "BTreeSet", "4User")}
    if constructor:
        del entries[scalar]
    symbols = {}
    for a, tokens in entries.items():
        symbols[a], = [n for n in funcs if "dying_next" in n and all(t in n for t in tokens)]
    symbols[0x57dfa10], = [n for n in funcs if "Dropper" in n and "Hip3DeployAction" in n]
    obj, sec, _ = funcs[symbols[0x57dfa10]]
    symbols[0x5242510], = [r["symbol"].removeprefix(".text.") for r, _ in HIGH["fields"](obj, sec)
                          if r["offset"] == 253]
    require("4User" in symbols[0x5242510], "set cleanup")

    parents = {DROP: {183: scalar}, 0x524cbb0: {105: actions, 168: actions},
               0x5859b30: {295: user, 487: user, 557: 0x5242510, 589: 0x5242510, 608: 0x57dfa10}}
    for a, calls in parents.items():
        buf = target(a)
        direct = {i.address+1: i.address+5+struct.unpack_from("<i", i.bytes, 1)[0]+a
                  for i in MD.disasm(buf, 0) if i.bytes[0] == 0xe8 and i.size == 5}
        require(all(direct.get(i) == dest for i, dest in calls.items()), ("caller", hex(a), direct))

    tree = {229: 0x64df4a0, 298: 0x64df4a0, 499: 0x64df4a0, 904: 0x64df4a0,
            911: 0x64a36e8, 917: 0x64df830, 926: 0x64a37a8, 932: 0x64df830}
    sites = {**dict.fromkeys(entries, tree), 0x5242510: {119: user},
             0x57dfa10: {183: user, 253: 0x5242510, 266: 0x63f0a50, 272: 0x64df4c0}}
    if constructor:
        # Walk the map drop's two object references, then check every nested edge.
        map_drop = 0x4dfe280
        symbols[map_drop], = [n for n, (_, _, y) in funcs.items()
                              if "5L1Map" in n and "Hip3DeployAction" in n and y["st_size"] == 108]
        obj, sec, _ = funcs[symbols[map_drop]]
        sites[map_drop] = {26: 0x524cbb0, 34: 0x5859b30, 63: 0x64df4a0, 96: 0x64df4a0, 104: 0x63f0a50}
        for r, _ in HIGH["fields"](obj, sec):
            if r["offset"] in (26, 34):
                symbols[sites[map_drop][r["offset"]]] = r["symbol"].removeprefix(".text.")
        require("BTreeMap" in symbols[0x524cbb0] and "VecDeque" in symbols[0x5859b30]
                and all("Hip3DeployAction" in symbols[a] and "4User" in symbols[a]
                        for a in (0x524cbb0, 0x5859b30)), "map arms")
        sites[0x524cbb0] = {105: actions, 126: 0x64df4a0, 168: actions, 964: 0x64df4a0,
                            971: 0x64a36e8, 977: 0x64df830}
        sites[0x5859b30] = {295: user, 487: user, 557: 0x5242510, 568: 0x64df4c0,
                            589: 0x5242510, 608: 0x57dfa10, 616: 0x63f0a50,
                            622: 0x64df4c0, 628: 0x64df4c0}
        print("from_unique_rows consumer")
    got = {**GOT, 0x64df830: (0x1680c10, "unwrap_failed")}
    records, locations = {}, {}
    for a, name in symbols.items():
        o, s, y = funcs[name]
        b, t = s.data(), target(a)
        require(y["st_value"] == 0 and y["st_size"] == len(t) == len(b), "tree extent")
        fields = list(HIGH["fields"](o, s))
        rows = [r for r, _ in fields]
        cmp = bp.compare(b, t, rows)
        require(cmp["relocation_qualified"] and not bp.compare(b, HIGH["flipped"](t, 0), rows)
                ["relocation_qualified"], "tree body")
        wrong = {hex(v): len(bp.compare(b, target(v), rows)["non_relocation_difference_offsets"])
                 for v in entries if v != a} if a in entries else {}
        require(all(n in (40, 76) for n in wrong.values()), "iterator swap")
        placed = bytearray(b)
        offsets = sites[a].copy()
        for r, item in fields:
            i, k, sym = r["offset"], r["kind"], r["symbol"]
            v = offsets.pop(i)
            require(r["addend"] == -4 and not r["symbol_offset"] and b[i:i+4] == bytes(4), "RELA")
            struct.pack_into("<i", placed, i, v-a-i-4)
            if v in got:
                require(k == 9 and relative[v] == got[v][0] and got[v][1] in sym, "slot")
            elif v in (0x64a36e8, 0x64a37a8):
                require(k == 2, "PC32")
                locations[hex(v)] = literal(o, item, elf, v, relative)
            else:
                expected = "_Unwind_Resume" if v == 0x63f0a50 else symbols[v]
                require(k == 4 and sym.removeprefix(".text.") == expected, "call")
        require(not offsets and placed == t, "tree placement")
        print(hex(a), len(b), "raw", cmp["raw_equal_bytes"], "fixed", cmp["non_relocation_bytes"],
              "swaps", wrong)
        records[hex(a)] = dict(symbol=name, frame=frames[a], source=digest(b), target=digest(t),
                               relocations=rows, comparison=cmp, swaps=wrong, sites=sites[a],
                               unwind=unwind(elf, frames[a], name, o, s))
    if constructor:
        require(len(records) == 7, "constructor closure")
        return dict(records=records, locations=locations)
    # Same machine body for a scalar map drop, but the call resolves to the wrong iterator.
    bad, = [n for n, (_, _, y) in funcs.items() if "BTreeMapjyE" in n and y["st_size"] == 139]
    o, s, _ = funcs[bad]
    (r, _), = HIGH["fields"](o, s)
    require(s.data() == funcs[symbols[0x5242510]][1].data()
            and r["offset"] == 119 and r["symbol"].removeprefix(".text.") == symbols[scalar],
            "wrong iterator control")
    return dict(records=records, callers=parents, locations=locations, wrong_drop=bad)


def collect(dest):
    with contextlib.redirect_stdout(io.StringIO()):
        code, doc = HIGH["collect"](dest)
    require(code == (HIGH["HERE"]/"bodies.bin").read_bytes()
            and doc == (HIGH["HERE"]/"census.json").read_text(), "visitor replay")
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == HIGH["SHA"], "node #115")
    elf = ELFFile(io.BytesIO(raw))
    frames = {f["start"]: f for f in eh_frame_records(raw)[1]}
    dyn = elf.get_section_by_name(".rela.dyn")
    relative = {o: a for o, k, a in struct.iter_unpack("<QQq", dyn.data()) if k == 8}
    memcpy, = [r for r in dyn.iter_relocations() if r["r_offset"] == 0x64df508]
    require(memcpy["r_info_type"] == 6 and
            elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy", "import")
    defs = {}
    for p in sorted((dest/"release/deps").glob("alt_state_decode_bin-*.rcgu.o.rcgu.o")):
        o = ELFFile(io.BytesIO(p.read_bytes()))
        for y in o.get_section_by_name(".symtab").iter_symbols():
            if y.name and isinstance(y["st_shndx"], int):
                defs[y.name] = o, o.get_section(y["st_shndx"]), y

    def target(a):
        return read(elf, a, frames[a]["end"]-a, ".text")

    caller = json.loads(doc)["records"][0]
    edge, = [r for r in caller["relocations"] if r["offset"] == 223]
    key = edge["symbol"].removeprefix(".text.")
    require(all(t in key for t in ("next_element_seed", "3Box", "Hip3Schema", "Copied")), "seed")
    pending = {SEED: key}
    records, data, objects = {}, {}, {}
    print("node #115", digest(raw), "0x48398b0 +223 ->", hex(SEED))
    while pending:
        a, key = pending.popitem()
        o, s, y = defs[key]
        b, t = s.data(), target(a)
        fields = list(HIGH["fields"](o, s))
        rows = [r for r, _ in fields]
        rec = dict(symbol=key, frame=frames[a], source=digest(b), target=digest(t), relocations=rows)
        records[hex(a)] = rec
        objects[a] = b
        require(y["st_info"]["type"] == "STT_FUNC" and y["st_value"] == 0
                and y["st_size"] == len(b), "symbol extent")
        if len(b) != len(t):
            require((a, len(b), len(t)) in ((0x524cbb0, 206, 985), (0x5859b30, 278, 632),
                                             (0x4dfe280, 109, 108)), "size")
            rec["extent_mismatch"] = len(b)
            print(hex(a), "extent mismatch", len(b), len(t))
            continue
        cmp = rec["comparison"] = bp.compare(b, t, rows)
        require(cmp["relocation_qualified"] == (a not in (SEED, 0x51db960)), "qualification")
        require(not bp.compare(b, HIGH["flipped"](t, 0), rows)["relocation_qualified"], "entry")
        if a != 0x51db960:
            rec["unwind"] = unwind(elf, frames[a], key, o, s)
        print(hex(a), len(t), "raw", cmp["raw_equal_bytes"], "fixed", cmp["equal_non_relocation_bytes"],
              "/", cmp["non_relocation_bytes"])
        if a not in SITES:
            continue
        sites = SITES[a].copy()
        placed = bytearray(b)
        for r, item in fields:
            i, k, name = r["offset"], r["kind"], r["symbol"]
            base = sites.pop(i)
            require(r["addend"] == -4 and not r["symbol_offset"] and b[i:i+4] == bytes(4), "field")
            struct.pack_into("<i", placed, i, base-a-i-4)
            if base in GOT:
                d, token = GOT[base]
                require(k == 9 and relative[base] == d and token in name, "GOT")
                if name in defs and d not in objects:
                    pending[d] = name
            elif base in (0x64df508, 0x63f0a50):
                require((base, k, name) in ((0x64df508, 9, "memcpy"), (0x63f0a50, 4, "_Unwind_Resume")), "import")
            elif base in (0x649cef8, 0x64a8db8, 0x44f07a, 0x7d06df):
                require(k == 2, "data")
                if item is None:
                    u, g, symbol = defs[name]
                    delta = symbol["st_value"]
                else:
                    u, g, delta = o, item, 0
                if base == 0x649cef8:
                    data[hex(base)] = literal(u, g, elf, base, relative)
                elif base == 0x64a8db8:
                    require(g.data() == read(elf, base, 32, ".data.rel.ro") == struct.pack("<4Q", 0, 0, 1, 0), "vtable")
                    (offset, kind, add, method, _), = relas(u, g)
                    require((offset, kind, add, relative[base+24]) == (24, 1, 0, 0x5616770)
                            and "Hip3Schema" in method, "method")
                    pending[0x5616770] = method.removeprefix(".text.")
                    data[hex(base)] = [0, 0, 1, hex(relative[base+24])]
                else:
                    size = 30 if base == 0x44f07a else 17
                    payload = g.data()[delta:delta+size]
                    require(read(elf, base, size, ".rodata") == payload and
                            (b"invalid type" in payload if size == 30 else payload == b"struct Hip3Schema"), "text")
                    data[hex(base)] = payload.hex()
            else:
                require(k == (2 if base == 0x57a6f70 else 4), "function")
                pending[base] = name.removeprefix(".text.")
        require(not sites, "missing field")
        diff = [i for i, (x, y) in enumerate(zip(placed, t)) if x != y]
        require(diff == (list(range(0x90, 0xb4)) if a == SEED else []), "placement")
        rec["sites"] = SITES[a]

    require(len(records) == 16 and set(data) == {"0x649cef8", "0x64a8db8", "0x44f07a", "0x7d06df"},
            "incomplete traversal")
    traces = []
    for fetch in (objects.__getitem__, target):
        b, u, e = map(fetch, (SEED, U8, ERROR))
        writes = paths(b, u, e)
        traces.append(dict(writes=writes, block=b[0x90:0xb4].hex()))
        print("stores", writes, "copy", b[0x90:0xb4].hex())
        for j, i in ((0, 0x16), (0, 0x3f), (0, 0x8d), (0, 0x9e if b == target(SEED) else 0xa1), (1, 111), (2, 127)):
            args = [b, u, e]
            args[j] = HIGH["flipped"](args[j], i)
            try:
                paths(*args)
            except (ValueError, KeyError):
                continue
            raise ValueError(("accepted mutation", j, i))
    print("two schedules, 32/32 byte origins, 12 rejected mutations")
    trees = iterators(dest, elf, frames, relative, target)
    constructor = iterators(dest, elf, frames, relative, target, constructor=True)
    shared = trees["records"].keys() & constructor["records"].keys()
    require(len(shared) == 4 and all(trees["records"][a]["source"] == constructor["records"][a]["source"]
                                     for a in shared), "cross-build overlap")
    return dict(trees=trees, constructor=constructor,
                target_sha256=HIGH["SHA"], caller=edge, functions=records, data=data, got=GOT, traces=traces)


if __name__ == "__main__":
    folder = Path(sys.argv[1]).resolve()
    if sys.argv[2:] == ["--build"]:
        HIGH["compile_probe"](folder)
    report = json.dumps(collect(folder), sort_keys=True, separators=(",", ":"))+"\n"
    if sys.argv[2:] == ["--write"]:
        (HERE/"records.json").write_text(report)
    elif report != (HERE/"records.json").read_text():
        raise ValueError("report changed")
