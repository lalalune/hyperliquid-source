"""Static #115 instruction replay and offline comparison with the Cargo library."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-001-symbol-prefix-115"))
import native
from native import cpu

if not __debug__:
    raise RuntimeError("assertions required")

OWNER, CHECK, GET = 0x46dbba0, 0x3c06c10, 0x3c068c0
ALLOC, FREE = 0x6355830, 0x635de30
BOOK, ROW, BUF = 0x72000000, 0x73000000, 0x74000000
BODIES = {OWNER: 1292, CHECK: 133, GET: 191}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


class Image(native.Image):
    def __init__(self):
        super().__init__()
        assert sha256(self.data).hexdigest() == native.SHA
        print("node115", native.SHA)
        self.insns = {}
        for va, size in BODIES.items():
            assert self.view.fde(va) == (va, va + size)
            code = self.view.read(va, size)
            body = list(MD.disasm(code, va))
            assert sum(i.size for i in body) == size
            self.insns.update((i.address, i) for i in body)
            print("FDE", hex(va), size, len(body), sha256(code).hexdigest())
            for i in body:
                if i.group(capstone.CS_GRP_JUMP):
                    assert i.operands[0].imm in self.insns
        sites = [0x2c004c3, 0x46dbf19, 0x46dbf39, 0x46dbf4d,
                 0x46dbf6b, 0x46dbf84, 0x46dc062]
        lo, hi = self.view.fde(sites[0])
        print("caller", hex(lo), hex(hi))
        caller = {i.address: i for i in MD.disasm(self.view.read(lo, hi-lo), lo)}
        self.insns.update(caller)
        peer = HERE.parent / "RE-010-i3924-spot-submit"
        record = json.loads((peer / "records.json").read_text())["records"][0]
        rebuilt = bytes.fromhex((peer / "rebuilt.hex").read_text())[:hi-lo]
        assert sha256(rebuilt).hexdigest() == record["source_body_sha256"]
        diff = {j for j, b in enumerate(rebuilt) if b != self.view.read(lo+j, 1)[0]}
        fields = {r["offset"]+j for r in record["relocations"] for j in range(4)}
        assert diff == fields and len(diff) == 44
        print("caller raw", len(rebuilt)-len(diff), "/", len(rebuilt), "different offsets",
              sorted(diff))
        for pc in (0x2c004b3, 0x2c004c3, 0x2c004c9, 0x2c004cb, 0x2c004d1):
            i = caller[pc]
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
        slots = {}
        for pc in sites:
            i = caller[pc] if pc == sites[0] else self.insns[pc]
            assert i.mnemonic == "call" and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
            slots[pc] = pc + i.size + i.disp
        self.slots = {}
        _, off, size = self.view.sections[".rela.dyn"]
        elf = ELFFile(self.view.file)
        syms = elf.get_section_by_name(".dynsym")
        for slot, info, add in struct.iter_unpack("<QQq", self.data[off:off+size]):
            if slot in slots.values():
                assert slot not in self.slots and info & 0xffffffff in (6, 8)
                self.slots[slot] = add if info == 8 else syms.get_symbol(info >> 32).name
        assert [self.slots[s] for s in slots.values()] == [
            OWNER, ALLOC, "memcpy", "bcmp", FREE, FREE, GET]
        for pc, slot in slots.items():
            target = self.slots[slot]
            print(hex(pc), "via", hex(slot), hex(target) if isinstance(target, int) else target)
        assert self.insns[0x46dbfcf].operands[0].imm == CHECK
        for pc in [0x46dbf3f, 0x46dbfa6, 0x46dbfb0, 0x46dbfba, 0x46dbfcf,
                   0x3c06c34, 0x3c068e5, 0x3c0694a, 0x46dc068, 0x46dc078]:
            i = self.insns[pc]
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)

    def fetch(self, pc):
        if pc not in self.cache:
            i = self.insns[pc]
            ins = cpu.decode(self.data, self.view.offset(pc), pc)
            assert i.size == ins.size
            self.cache[pc] = ins
        return self.cache[pc]


class Replay(native.Machine):
    def __init__(self, image, raw, row):
        super().__init__(image, len(raw))
        self.regions.extend([(cpu.STACK-64, cpu.STACK), (BOOK, BOOK+0x200),
                             (ROW, ROW+160)])
        self.query = None
        self.calls = []
        self.size = 0
        self.mem.update(enumerate(raw, cpu.INPUT))
        self.mem.update(enumerate(bytes([0xa5])*0x148, cpu.STACK))
        self.store(cpu.STACK+0x148, 8, cpu.RETURN_MARK)
        # Run the registered caller argument setup up to the slot call.
        self.set_reg(cpu.RSI, BOOK-0x90)
        self.set_reg(cpu.R8, cpu.INPUT)
        self.set_reg(cpu.R15, len(raw))
        self.pc = 0x2c004b3
        for _ in range(4):
            self.step()
        assert self.pc == 0x2c004c3 and self.get(cpu.RDX, 64) == BOOK
        self.store(cpu.STACK+8, 8, self.get(cpu.RDX, 64))
        self.store(BOOK+0x48+0xa0, 8, int(bool(row)))
        if row:
            self.store(BOOK+0x48+0x98, 8, ROW)
            for offset, value in zip((0x98, 0x18, 0x38), row):
                self.store(ROW+offset, 8, value)
        self.set_reg(cpu.RSP, cpu.STACK)
        self.set_reg(cpu.R14, self.get(cpu.RDI, 64))
        self.set_reg(cpu.R15, self.get(cpu.RSI, 64))
        self.put(cpu.R13, 64, None)

    def call(self, target, where):
        dst, src, n = (self.get(r, 64) for r in (cpu.RDI, cpu.RSI, cpu.RDX))
        if target in (CHECK, GET):
            assert src == BOOK+0x48 and n is not None
            if target == CHECK:
                self.query = n
            assert n == self.query
            self.calls.append(target)
            return cpu.Machine.call(self, target, where)
        value = None
        if target == ALLOC:
            assert 1 <= dst <= 20 and not self.size
            self.size = dst
            self.regions.append((BUF, BUF+dst))
            value = BUF
        elif target == "memcpy":
            assert dst == BUF and n == self.size
            content = self.load(src, n)
            assert content is not None
            self.store(dst, n, content)
            value = dst
        elif target == "bcmp":
            assert dst == BUF and n == self.size and src == cpu.INPUT+12
            value = int(self.load(dst, n) != self.load(src, n))
        elif target == FREE:
            assert dst == BUF and src == self.size and self.size
            self.regions.pop()
            self.size = 0
        else:
            # Abstract the opaque error cleanup. Check the actual post-call
            # fallthrough separately, assuming normal return.
            assert where == 0x46dbd52 and target == 0x46ec470
            assert self.load(dst, 2) == 0xfc
        for r in cpu.CALLER_SAVED:
            self.put(r, 64, None)
        self.flags = [None]*4
        self.xmm = [None]*16
        if value is not None:
            self.set_reg(cpu.RAX, value)

    def result(self):
        try:
            self.run(native.ENTRY)
        except cpu.Done as done:
            assert done.how == "ret" and self.get(cpu.RSP, 64) == cpu.STACK+0x150
        assert not self.size
        tag = self.get(cpu.RAX, 64)
        assert tag in (0, 1)
        value = self.get(cpu.RDX, 64) if tag else None
        assert not tag or value is not None
        assert self.calls == ([] if self.query is None else [CHECK, GET] if tag else [CHECK])
        # Resume after the resolver call and check payload use on success only.
        self.pc = 0x2c004c9
        self.step()
        self.step()
        if tag:
            assert self.pc == 0x2c004d1
            self.step()
            assert self.get(cpu.R12, 64) == value
        else:
            assert self.pc == 0x2c00616
        return self.query, value


def cases():
    for key in (0, 1, 17, 2**48):
        for side in (0, 1):
            yield b"outcomeToken" + str(10*key+side).encode(), (key, 42+key, 91+key)
    for raw in native.stimuli():
        yield raw, ()
    for key in [0, 1, 9, 10, 99, 100, 2**32, cpu.U64//10]:
        for side in range(10):
            n = key*10 + side
            raw = b"outcomeToken" + str(n).encode()
            for k in [key, key ^ 1]:
                yield raw, (k, cpu.U64, 0)
            for prefix in [b"+", b"0"]:
                yield b"outcomeToken" + prefix + str(n).encode(), (key, 17, 29)


def excerpt(path, suffix):
    with path.open("rb") as f:
        elf = ELFFile(f)
        section, = [s for s in elf.iter_sections()
                    if s.name.startswith(".text.") and suffix in s.name]
        print(section.name, section.data_size, section.data().hex())
        reloc = elf.get_section_by_name(".rela" + section.name)
        if reloc:
            syms = elf.get_section(reloc["sh_link"])
            for r in reloc.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                print("RELA", r["r_offset"], r["r_info_type"],
                      sym.name or elf.get_section(sym["st_shndx"]).name, r["r_addend"])
        else:
            print("no relocations")


def compare():
    image = Image()
    counts = Counter()
    seen = set()
    inputs, expected = [], []
    for raw, row in cases():
        m = Replay(image, raw, row)
        key, token = m.result()
        seen.update(m.seen)
        counts["hit" if m.calls and token is not None else "miss" if m.calls
               else "direct" if token is not None else "reject"] += 1
        inputs.append(raw.hex() + ":" + " ".join(map(str, row)) + "\n")
        expected.append(" ".join("-" if x is None else str(x) for x in (key, token)))
    for start, size in BODIES.items():
        visits = [image.insns[a] for a in seen if start <= a < start+size]
        print("visited", hex(start), len(visits), sum(i.size for i in visits), "bytes")
    for raw, row, want in [(b"outcomeToken11", (1, 42, 91), (1, 91)),
                           (b"outcomeToken11", (0, 42, 91), (1, None)),
                           (b"outcomeToken011", (1, 42, 91), (None, None))]:
        got = Replay(image, raw, row).result()
        assert got == want
        print("control", raw.decode(), row, got)
    image.close()
    print(len(inputs), dict(counts), "expected sha256",
          sha256(("\n".join(expected)+"\n").encode()).hexdigest())

    source = Path("src/node115-symbol-prefix")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
            "-C", "codegen-units=1", "--emit=link,obj"]
    print(subprocess.check_output(rust[:2]+["-V"], text=True).strip())
    for mutant in [False, True]:
        out = Path("work/exchange14") / ("mutant" if mutant else "original")
        out.mkdir(exist_ok=True, parents=True)
        root = source / "resolver.rs"
        if mutant:
            code = root.read_text()
            assert code.count("tokens[side as usize]") == 1
            root = out / "resolver.rs"
            root.write_text(code.replace("tokens[side as usize]", "tokens[0]"))
            (out / "lib.rs").write_bytes((source / "lib.rs").read_bytes())
        subprocess.run(rust + ["--out-dir", str(out), "--crate-name=node115_symbol_prefix", "--crate-type=rlib",
                               str(root)], check=True)
        subprocess.run(rust + ["--out-dir", str(out), str(HERE.relative_to(ROOT) / "probe.rs"), "--extern",
                               f"node115_symbol_prefix={out}/libnode115_symbol_prefix.rlib"], check=True)
        actual = subprocess.check_output([out / "probe"], input="".join(inputs),
                                         text=True).splitlines()
        assert len(actual) == len(expected)
        diffs = [i for i, pair in enumerate(zip(actual, expected)) if pair[0] != pair[1]]
        print("side-zero mutant" if mutant else "original", "differences", len(diffs))
        if mutant:
            assert len(diffs) == 12
            i = diffs[0]
            print("first mismatch", inputs[i].strip(), expected[i], "!=", actual[i])
        else:
            assert not diffs, diffs[:10]
            excerpt(out / "probe.o", ".text.probe")
            for name in ("observe", "decimal_bytes"):
                excerpt(out / "node115_symbol_prefix.o", name)


if __name__ == "__main__":
    compare()
