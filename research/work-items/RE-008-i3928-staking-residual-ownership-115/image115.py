"""Read node #115: sections, relocations, FDEs, string tokens and callers."""
import bisect, collections, re, struct
from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

RUSTC = "59807616e1fa2540724bfbac14d7976d7e4a3860/"


class Image:
    def __init__(self, data):
        self.data = data
        off = struct.unpack_from("<Q", data, 40)[0]
        num, names = struct.unpack_from("<HH", data, 60)
        rows = [struct.unpack_from("<IIQQQQIIQQ", data, off + 64 * i) for i in range(num)]
        base = rows[names][4]
        self.named = [(data[base + r[0]:data.index(b"\0", base + r[0])].decode(), r) for r in rows]
        self.sec = dict(self.named)
        self.rela = dict()
        for _, r in self.named:
            if r[1] == 4:
                for o in range(r[4], r[4] + r[5], 24):
                    at, info, add = struct.unpack_from("<QQq", data, o)
                    if info == 8:
                        self.rela[at] = add
        hdr = self.sec[".eh_frame_hdr"]
        self.fde = dict()
        for i in range(struct.unpack_from("<I", data, hdr[4] + 8)[0]):
            at = hdr[3] + struct.unpack_from("<ii", data, hdr[4] + 12 + 8 * i)[1]
            _, _, pc, size = struct.unpack("<IIiI", self.read(at, 16))
            self.fde[at + 8 + pc] = size
        self.starts = sorted(self.fde)
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.memo = dict()

    def section(self, va):
        for name, r in self.named:
            if r[2] & 2 and r[1] != 8 and r[3] <= va < r[3] + r[5]:
                return name, r
        return "", None

    def read(self, va, n):
        _, r = self.section(va)
        return bytes(self.data[r[4] + va - r[3]:r[4] + min(va - r[3] + n, r[5])]) if r else b""

    def function(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return self.starts[i] if i >= 0 and va < self.starts[i] + self.fde[self.starts[i]] else None

    def tokens(self, va):
        """field: string operand with its length, text: string constant, path: panic Location file."""
        if va in self.memo:
            return self.memo[va]
        code, out = list(self.md.disasm(self.read(va, self.fde[va]), va)), []
        for n, i in enumerate(code):
            for op in i.operands:
                if op.type != X86_OP_MEM or op.mem.base != X86_REG_RIP:
                    continue
                at = i.address + i.size + op.mem.disp
                name = self.section(at)[0]
                if name == ".rodata" and i.mnemonic == "lea":
                    run = re.match(rb"[\x20-\x7e]*", self.read(at, 80)).group().decode()
                    for w in code[max(0, n - 5):n + 6]:
                        if w.mnemonic in ("mov", "push") and w.operands[-1].type == X86_OP_IMM:
                            if 2 <= w.operands[-1].imm <= len(run):
                                out.append("field:" + run[:w.operands[-1].imm])
                                break
                elif at in self.rela and name.startswith(".data.rel.ro") and at + 8 not in self.rela:
                    size = struct.unpack("<Q", self.read(at + 8, 8))[0]
                    if 0 < size < 160 and self.section(self.rela[at])[0] == ".rodata":
                        raw = self.read(self.rela[at], size)
                        if re.fullmatch(rb"[\x20-\x7e]+", raw):
                            s = raw.decode()
                            short = s.split(RUSTC)[-1].split("/z_vendor/")[-1]
                            out.append("path:" + short if s.endswith(".rs") else "text:" + s)
        self.memo[va] = list(dict.fromkeys(out))
        return self.memo[va]

    def callers(self, wanted):
        """Functions with a direct call/jmp, or a GOT-slot reference, to each wanted function."""
        text, got = self.sec[".text"], self.sec[".got"]
        code = bytes(self.data[text[4]:text[4] + text[5]])
        slots = dict((at, add) for at, add in self.rela.items() if got[3] <= at < got[3] + got[5] and add in wanted)
        out = collections.defaultdict(set)
        for p in range(len(code) - 5):
            b = code[p]
            if b & 0xFE == 0xE8 or b & 0xC7 == 5:
                to = text[3] + p + 5 + int.from_bytes(code[p + 1:p + 5], "little", signed=True)
                hit = (to if to in wanted else None) if b & 0xFE == 0xE8 else slots.get(to)
                if hit is not None:
                    src = self.function(text[3] + p)
                    if src is not None and src != hit:
                        out[hit].add(src)
        return out
