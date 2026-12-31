"""RE-009. Static ELF, complete compiler sections and the checkpoint writer table."""
from argparse import ArgumentParser
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-hash-batch-identity"))
from check import ROOT, Target, compare, functions, mutations, operands, require, sections, sha
from links import imports, location

# Each key is a full .text FDE. Three already belong to other packets.
SITES = {
    "select": (0x3d5dca0, "from_iter_in_place17h"),
    "drop_prefix": (0x3d54b40, "InPlaceDrop$LT$checkpoint_probe"),
    "drop_tail": (0x3d65110, "..Filter$LT$alloc..vec..into_iter..IntoIter"),
    "marker_display": (0x1699c10, "44_$LT$$RF$T$u20$as$u20$core..fmt..Display"),
    "message": (0x41ca900, "..LimitedDisplay$LT$"),
    "directory": (0x41ca800, "..LimitedDisplay$LT$"),
    "quoted": (0x44dbc00, "checkpoint_probe..Quoted$LT$"),
    "write_str": (0x14cd3b0, "checkpoint_probe..limited_display..LimitedWriter"),
    "write_char": (0x41c6bb0, "3fmt5Write10write_char17h"),
    "write_fmt": (0x41c6cf0, "3fmt5Write9write_fmt17h"),
    "arguments": (0x1688720, "9ArgumentsNtB5_7Display3fmt"),
}
TABLE = 0x6482698
SITE = 0x6479ce0
DATA = {
    0x44c7fa: b"\xc0\x14/MARKED_FOR_DELETION\0",
    0x7bd544: b"straggler evm state checkpoint",
    0x44be3b: b"\xc0\x15 @@ [checkpoint.dir: \xc0\x01]\0",
    0x43b857: b"\xc0\0",
    0x7c7014: b"[...]",
}
EXTERNAL = {
    0x635de30: "_rjem_sdallocx", 0x141e3a0: "format12format_inner",
    0x1500d20: "6report7is_file", 0x150b310: "6report4warn", 0x63f0a50: "_Unwind_Resume",
    0x1680500: "4core3fmt5write", 0x1689750: "5Debug3fmt", 0x167fa70: "9Formatter3pad",
}


def build(out):
    cmd = ["cargo", "rustc", "--offline", "--locked", "--release", "--manifest-path",
           str((HERE / "checkpoint/Cargo.toml").relative_to(ROOT)), "--target-dir", str(out),
           "--", "-Ccodegen-units=1"]
    print("RUSTFLAGS='-C save-temps'", *cmd, flush=True)
    subprocess.run(cmd, cwd=ROOT, env={**os.environ, "CARGO_BUILD_JOBS": "3",
                   "RUSTFLAGS": "-C save-temps", "RUSTUP_TOOLCHAIN": "1.95.0"}, check=True)


class LocalData:
    """Read the exact section or mergeable string named by a local RELA."""
    def __init__(self, data):
        self.data = data
        self.secs = sections(data)
        self.headers = struct.unpack_from("<Q", data, 40)[0]
        self.stride = struct.unpack_from("<H", data, 58)[0]
        self.symtab, = [i for i, s in enumerate(self.secs) if s["type"] == 2]
        self.symbols = list(struct.iter_unpack("<IBBHQQ", self.read(self.symtab)))
        strings = self.read(self.links(self.symtab)[0])
        self.named = {strings[o:strings.index(0, o)].decode(): (i, v, n)
                      for o, _, _, i, v, n in self.symbols if o and i}

    def read(self, index):
        s = self.secs[index]
        return self.data[s["offset"]:s["offset"] + s["size"]]

    def links(self, index):
        return struct.unpack_from("<II", self.data, self.headers + self.stride * index + 40)

    def section(self, name):
        idx, = [i for i, s in enumerate(self.secs) if s["name"] == name]
        return idx

    def constant(self, name, expected):
        if name.startswith(".Lanon."):
            idx, v, n = self.named[name]
            require(self.secs[idx]["name"].startswith(".rodata."), name)
            raw = self.read(idx)[v:v+n]
        else:
            require(name.startswith(".rodata."), name)
            raw = self.read(self.section(name))
        require(raw == expected, (name, raw.hex(), expected.hex()))

    def vtable(self, target, name, symbols, address=TABLE, methods=(0x14cd3b0, 0x41c6bb0, 0x41c6cf0)):
        index = self.section(name)
        rela = self.section(".rela" + name)
        require(self.links(rela) == (self.symtab, index), "wrong table RELA")
        data = self.read(index)
        require(data == target.read(address, 48) == struct.pack("<6Q", 0,16,8,0,0,0), "writer header")
        slots = {}
        for off, info, addend in struct.iter_unpack("<QQq", self.read(rela)):
            _, kind, _, i, v, _ = self.symbols[info >> 32]
            require((info & 0xffffffff, addend, kind & 15, v) == (1,0,3,0), "table method")
            va = target.relative[address + off]
            require(self.secs[i]["name"] == ".text." + symbols[va], "different writer")
            slots[off] = va
        require(slots == dict(zip((24,32,40),methods,strict=True))
                and not any(address + i in target.relative for i in range(24)), "writer slot")
        return dict(address=address, raw=data.hex(), section=name,
                    methods=[dict(offset=o, symbol=symbols[v], target=v) for o,v in slots.items()])


def extracted(out):
    deps = out / "release/deps"
    obj, = deps.glob("checkpoint_probe-*.checkpoint_probe.*.rcgu.o")
    core, = deps.glob("checkpoint_probe-*.core-*.core.*.rcgu.o")
    data = obj.read_bytes()
    tokens = [tok for _,tok in SITES.values()]
    found = list(functions(data, tokens))
    found.extend(functions(core.read_bytes(), [SITES["arguments"][1]]))
    result = {}
    for role, (va, token) in SITES.items():
        candidates = [(k,b,f) for k,b,f in found if token in k]
        if role in ("directory", "message"):
            candidates = [(k,b,f) for k,b,f in candidates
                          if ("Quoted" in f[0][1]) == (role == "directory")]
        result[va], = candidates
    return result, LocalData(data)


def callsite(target):
    start = 0x38c56f0
    data = target.body(start)
    ins = {i.address:i for i in target.disassemble(start, data)}
    i = ins[0x38c615e]
    require(i.mnemonic == "call" and i.op_str == "0x3d5dca0", "wrong caller")
    require(imports(target)[0x63f0a50] == "_Unwind_Resume", "unwind")
    require(location(target, SITE) == "engine.rs:557:17" and
            target.read(target.relative[SITE],21) == b"l1/src/abci/engine.rs", "warning location")
    return dict(start=start, end=start+len(data), body_sha256=sha(data), call=i.address,
                location=location(target,SITE), path_address=target.relative[SITE])


def audit(target, out):
    found, local = extracted(out)
    symbols = {va:k for va,(k,_,_) in found.items()}
    bodies = bytearray()
    records = []
    table = None
    for role, (va, _) in SITES.items():
        key, source, fields = found[va]
        native = target.body(va)
        end = va + len(native)
        decoded = operands(target.disassemble(va,native),va,end)
        relocations = [r for r,_,_ in fields]
        if role == "select":
            require(len(native) == 784 and len(source) != 784 and len(fields) == 19, "collector extent")
            diff = dict(status="unmatched-extent", relocation_qualified=False)
        else:
            diff = compare(source,native,relocations)
            require(diff["relocation_qualified"], role)
            require(list(decoded) == [r["offset"] for r in relocations], "field coverage")
            if fields:
                mutations(target,va,source,native,relocations)
            else:
                require(source == native and not compare(source,bytes([native[0]^1])+native[1:],[])
                        ["relocation_qualified"], "raw control")
        print(hex(va), role, "native", len(native), "compiled", len(source),
              "raw equal", diff.get("raw_equal_bytes","n/a"), "references", len(fields), flush=True)
        # For an unmatched extent this pairs references only by order. No bytes
        # are compared or masked, and both sets of offsets are recorded.
        links = []
        for (r, name, _), (off,(insn, addr)) in zip(fields, decoded.items(), strict=True):
            link = dict(source_symbol=name, source_offset=r["offset"], target_offset=off,
                        site=insn.address, mnemonic=insn.mnemonic, effective_va=addr)
            if addr in DATA:
                local.constant(name, DATA[addr])
                require(target.read(addr,len(DATA[addr])) == DATA[addr], "target constant")
                link["equal_data"] = DATA[addr].hex()
            elif addr == TABLE:
                match = local.vtable(target, name, symbols)
                require(table is None or table == match, "writer table alias")
                table = match
            elif addr == SITE:
                require(name.startswith(".data.rel.ro."), "missing source location")
                link["location_difference"] = "probe call site differs"
            else:
                dest = target.relative.get(addr,addr)
                if dest in symbols:
                    require(name == symbols[dest], (role,name,hex(dest)))
                else:
                    require(EXTERNAL[dest] in name, (role,name,hex(dest)))
                link["target"] = dest
                if dest in target.fdes:
                    link["target_fde_sha256"] = sha(target.body(dest))
            links.append(link)
        records.append(dict(role=role, start=va, end=end, target_body_sha256=sha(native),
                            symbol=key, source_offset=len(bodies), source_length=len(source),
                            source_body_sha256=sha(source), relocations=relocations,
                            comparison=diff, links=links))
        bodies.extend(source)
    require(table is not None, "missing table")
    return bytes(bodies), dict(target_sha256=sha(target.data), caller=callsite(target),
                               writer=table, records=records)


if __name__ == "__main__":
    parser = ArgumentParser()
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/abci-evm-identity")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = Target()
    build(args.target_dir.resolve())
    bodies, result = audit(target,args.target_dir.resolve())
    for path, data in [(HERE/"bodies.bin", bodies),
                       (HERE/"compiled.json", (json.dumps(result,indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, str(path))
        print(path.name, sha(data))
