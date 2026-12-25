"""Bound plain ErrorImpl dispatch in one verified node. No registry inputs."""
from collections import Counter
from pathlib import Path
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
ITEMS = ROOT / "research/work-items"
FP = ITEMS / "RE-009-i3910-indirect-fp"
PRIOR = ITEMS / "RE-009-i3910-traits35"
sys.path[:0] = [str(ROOT / "tools"), str(FP)]
import bindings
import flow
from flow import Binary, require, sha, via_rip, detail, end

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RELRO = ".data.rel.ro"


def read(path):
    return json.loads(path.read_bytes())


def only(rows):
    result, = rows
    return result


def masked(raw, fields):
    out = bytearray(raw)
    for offset in fields:
        require(0 <= offset <= len(raw) - 4, "invalid field")
        out[offset:offset+4] = bytes(4)
    return bytes(out)


def check_identity(observed, expected):
    require(observed == expected, "typed identity")


def check_layout(inner, outer):
    n, align = inner
    require(align in (1, 2, 4, 8) and n % align == 0 and outer == [((56+n+7)//8)*8, 8],
            "ErrorImpl layout")


def check_table(blob, slots, starts):
    require(blob == bytes(48) and len(slots) == 6 and all(k in starts for k in slots),
            "six RELATIVE method slots")


def report_key(record):
    return (record["cast"]["literal"], record["inner"]["type_id"]["literal"],
            record["outer"]["type_id"]["literal"])


def model_key(model):
    return (model["methods"][3]["literal"], model["inner"]["type_id"]["literal"],
            model["outer"]["type_id"]["literal"])


def signature(model):
    return model["size"], [f["offset"] for f in model["fields"]], bytes.fromhex(model["body"])


class Inspection:
    def __init__(self):
        self.previous = read(PRIOR / "records.json")
        self.compiler = read(HERE / "compiler.json")
        self.b = Binary(read(FP / "inputs.json"))
        self.elf = self.b.image
        require(self.previous["target_sha256"] == flow.u.SHA256 == SHA, "one target")
        self.rel = {a: v for a, (kind, v) in self.b.rela.items() if kind == 8}
        self.fdes = self.elf.fdes
        self.keyed = {model_key(m): tag for tag, m in self.compiler["main"]["types"].items()}
        require(len(self.keyed) == 5, "five typed signatures")
        self.facts = {}

    def size(self, a):
        return self.fdes[a]["end"] - a

    def code(self, a):
        return self.elf.body(a, self.size(a))

    def record(self, a):
        if a not in self.facts:
            self.facts[a] = dict(end=hex(self.fdes[a]["end"]), body_sha256=sha(self.code(a)))
        return self.facts[a]

    def word(self, a):
        if a in self.rel:
            return self.rel[a]
        require(a not in self.b.rela, "unsupported relocation")
        return int.from_bytes(self.b.read(RELRO, a, 8), "little")

    def target(self, a, offset):
        return a + offset + 4 + struct.unpack_from("<i", self.code(a), offset)[0]

    def insist(self, a, model):
        n, fields, raw = signature(model)
        require(self.size(a) == n and masked(self.code(a), fields) == raw, f"method body {a:#x}")
        self.record(a)
        return self.target(a, only(fields)) if len(fields) == 1 else None

    def identity(self, address):
        return dict(address=hex(address), literal=self.b.read(".rodata", address, 16).hex())

    def dyn(self, addr):
        data = self.b.read(RELRO, addr, 88)
        words = [self.word(addr+i) for i in range(0, 88, 8)]
        require(addr % 8 == 0 and all(self.rel.get(addr+i) in self.fdes for i in (24, 32, 48, 56, 64, 72, 80))
                and (words[0] == 0 or words[0] in self.fdes), "dyn Error shape")
        display = self.rel[addr+40]
        require([self.word(display+i) for i in range(0, 32, 8)] == words[:3] + [words[4]],
                "dyn Display supertrait")
        getter = words[7]
        pattern = self.compiler["main"]["types"]["quote"]["inner"]["type_id"]
        typ = self.identity(self.insist(getter, pattern))
        return dict(address=hex(addr), layout=words[1:3], slots=list(map(hex, words)),
                    raw_sha256=sha(data), type_id=typ)

    def filter(self):
        sec = self.elf.secs[RELRO]
        lo = sec["address"]
        hi = lo + sec["size"]
        sample = self.compiler["main"]["types"]["quote"]["methods"]
        shapes = {i: signature(sample[i]) for i in (1, 2, 3, 5)}
        sets = {k: {} for k in ("six", "borrow", "boxed", "cast", "no_backtrace")}

        def fits(i):
            n, fields, raw = shapes[i]
            a = roles[i]
            return self.size(a) == n and masked(self.code(a), fields) == raw

        for table in sorted(self.rel):
            if not (lo <= table <= hi - 48 and table % 8 == 0):
                continue
            roles = tuple(self.rel.get(table+i) for i in range(0, 48, 8))
            if not all(r in self.fdes for r in roles):
                continue
            check_table(self.b.read(RELRO, table, 48), roles, self.fdes)
            sets["six"][table] = roles
            for name, i in zip(("borrow", "boxed", "cast", "no_backtrace"), (1, 2, 3, 5)):
                if fits(i):
                    sets[name][table] = roles
        tables = sets["borrow"]
        require(tables.keys() == sets["cast"].keys() == (sets["boxed"].keys() & sets["no_backtrace"].keys()),
                "independent table selectors")
        counts = {name: [len(rows), len({row[0] for row in rows.values()})] for name, rows in sets.items()}
        self.census = dict(filters=counts, boxed_only=list(map(hex, sorted(sets["boxed"].keys()-tables.keys()))))
        return tables

    def deallocator(self, a, size):
        code = self.b.decode(a)
        sizes = [i for i in code if i.mnemonic == "mov" and i.op_str == f"esi, {size:#x}"]
        require(len(sizes) == 2, "normal and cleanup allocation sizes")
        release = []
        for i in sizes:
            ix = code.index(i)
            j = next(op for op in code[ix+1:] if op.mnemonic in ("jmp", "call"))
            if via_rip(j) is None:
                require(j.mnemonic == "jmp" and j.op_str == "rax" and
                        any(k.mnemonic == "mov" and k.op_str.startswith("r15, ") and
                            self.rel.get(via_rip(k)) == 0x635DE30 for k in code[:ix]) and
                        any(k.mnemonic == "mov" and k.op_str == "rax, r15" for k in code[ix:code.index(j)]),
                        "indirect free")
            else:
                require(self.b.dest(j) == 0x635DE30, "free")
            release.append([hex(i.address), hex(j.address)])
        return release

    def constructor(self, table, a, off, size):
        code = self.b.decode(a)
        ix = next(i for i, op in enumerate(code) if op.address == a+off)
        lea, spill = code[ix:ix+2]
        require(lea.mnemonic == "lea" and lea.op_str.startswith("rax, ") and via_rip(lea) == table
                and spill.mnemonic == "mov" and spill.op_str.endswith("], rax") and "[rsp" in spill.op_str,
                "vtable address and spill")
        stack = spill.op_str.split("ptr ")[1].split(",")[0]
        alloc = next(i for i in code[ix:] if i.mnemonic == "call")
        j = code.index(alloc)
        require(self.b.dest(alloc) == 0x6355830 and code[j-1].op_str == f"edi, {size:#x}"
                and code[j+1].mnemonic == "test" and code[j+1].op_str == "rax, rax", "malloc layout")
        reload = next(i for i in code[j+2:] if i.op_str == f"xmm0, xmmword ptr {stack}")
        write = next(i for i in code[code.index(reload)+1:] if i.op_str == "xmmword ptr [rax], xmm0")
        area = code[j+2:code.index(write)]
        require(reload.mnemonic == write.mnemonic and write.mnemonic in ("movups", "movdqu")
                and sum(op.mnemonic == "je" for op in area) == 1 and
                not any(op.mnemonic in ("jmp", "call", "ret") for op in area), "header initialization")
        for inst in area:
            require("rax" not in {flow.register(inst, k) for k in inst.regs_access()[1]}, "allocation clobber")
        for inst in code[code.index(reload)+1:code.index(write)]:
            require("xmm0" not in {flow.register(inst, k) for k in inst.regs_access()[1]}, "header clobber")
        inline = off > 10
        if inline:
            require((a, off) == (0x5A35F50, 0x1DB2) and stack == "[rsp + 0x160]", "inline exception")
        else:
            tail = code[code.index(write)+1:]
            require(off in (5, 7) and next(i.mnemonic for i in tail if i.mnemonic not in ("add", "pop")) == "ret",
                    "ordinary owner return")
        self.record(a)
        return dict(start=hex(a), inline=inline, header=[hex(x.address) for x in (lea, spill, alloc, reload, write)],
                    stack=stack, size=size)

    def map_tables(self, extra):
        tables = self.filter()
        users = bindings.direct_users(self.b, set(tables) | set(extra))
        output = {}
        for a, methods in tables.items():
            for addr in methods:
                self.record(addr)
            inner, outer = self.dyn(self.target(methods[1], 7)), self.dyn(self.target(methods[2], 6))
            check_layout(inner["layout"], outer["layout"])
            n = outer["layout"][0]
            inits = [self.constructor(a, s, off, n) for s, off, kind in users[a] if kind == "lea"]
            require(len(inits) == len(users[a]) and sum(not x["inline"] for x in inits) == 1,
                    "unique noninline constructor")
            rec = dict(methods=list(map(hex, methods)), inner=inner, outer=outer,
                       cast=self.identity(self.target(methods[3], 8)), constructors=inits,
                       releases=[self.deallocator(m, n) for m in (methods[0], methods[4])])
            rec["tag"] = self.keyed.get(report_key(rec))
            output[hex(a)] = rec
        self.census.update(tables=len(output), drops=len({r["methods"][0] for r in output.values()}),
                           groups=len({report_key(r) for r in output.values()}),
                           constructors=sum(len(r["constructors"]) for r in output.values()),
                           types=dict(Counter(r["tag"] or "other" for r in output.values())))
        self.tables = output
        self.users = {a: users[a] for a in extra}
        return output
