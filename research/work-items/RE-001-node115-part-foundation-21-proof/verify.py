"""Static #115 fresh writer, three callers and an input-only Rust comparison."""
import hashlib
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRITER = 0x45927a0
# Entry, end, .eh_frame record, writer call
OWNERS = {
    8: (0x47172c0, 0x4717433, 0xef9fa4, 0x471733b),
    16: (0x47175b0, 0x471771b, 0xef9fdc, 0x4717624),
    20: (0x4717440, 0x47175ab, 0xef9fc0, 0x47174b4),
    0: (WRITER, 0x4592977, 0xed66f8, None),
}
BUF = 0x200003


class Image:
    note_target = None
    panic_targets = set()

    def __init__(self):
        path = ROOT / "artifacts/node/115/hl-node"
        self.data = path.read_bytes()
        if not (hashlib.sha256(self.data).hexdigest() == SHA):
            raise AssertionError()
        print("RE-001 #3906 Linux x86-64 #115", SHA, "capstone", capstone.__version__)
        with path.open("rb") as f:
            elf = ELFFile(f)
            text = elf.get_section_by_name(".text")
            eh = elf.get_section_by_name(".eh_frame")
            bias = text["sh_addr"] - text["sh_offset"]
            if not (eh["sh_addr"] == eh["sh_offset"] == 0xca6ed8):
                raise AssertionError()
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.code = {}
        self.starts = {}
        for n, (lo, hi, fde, call) in OWNERS.items():
            size, cie, rel, extent = struct.unpack_from("<IIiI", self.data, fde)
            if not (size >= 12 and fde + 4 - cie == eh["sh_addr"]):
                raise AssertionError()
            if not (fde + 8 + rel == lo and extent == hi - lo):
                raise AssertionError()
            if not (text["sh_addr"] <= lo < hi <= text["sh_addr"] + text["sh_size"]):
                raise AssertionError()
            ins = list(md.disasm(self.data[lo-bias:hi-bias], lo))
            if not (ins[-1].mnemonic == "ret" and ins[-1].address + ins[-1].size == hi):
                raise AssertionError()
            self.starts[n] = {i.address for i in ins}
            if not ([i.address for i in ins if i.mnemonic == "call"] == ([call] if call else [])):
                raise AssertionError()
            print(f"FDE {fde:#x} [{lo:#x},{hi:#x}) {extent}B {len(ins)} instructions")
            for i in ins:
                a = i.address
                d = cpu.decode(self.data, a - bias, a)
                if not (d.size == i.size):
                    raise AssertionError()
                self.code[a] = d
                if i.mnemonic.startswith("j"):
                    if not (int(i.op_str, 16) in self.starts[n]):
                        raise AssertionError()
                if a == call:
                    if not (int(i.op_str, 16) == d.target == WRITER):
                        raise AssertionError()
                if a == call or a in (0x4717336, 0x47174ac, 0x471761c, 0x47174be,
                                      0x47174c2, 0x45927a1, 0x459289b, 0x45928c0,
                                      0x4592912, 0x4592918, 0x459293f, 0x459295d,
                                      0x459296d, 0x4592971):
                    print(f"{a:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

    def fetch(self, a):
        return self.code[a]

    def read_only(self, a):
        raise ValueError(f"unknown read {a:#x}")


class Machine(cpu.Machine):
    def shift(self, kind, value, count, bits):
        if kind != 0:
            return super().shift(kind, value, count, bits)
        if not (bits == 64 and 1 < count < 64):
            raise AssertionError()
        result = ((value << count) | (value >> (64-count))) & cpu.U64
        self.flags[0], self.flags[3] = bool(result & 1), None
        return result


def observe(image, a, b, data):
    n = len(data)
    owner = n if n in (8, 16, 20) else 20
    entry, _, _, call = OWNERS[owner]
    m = Machine(image)
    m.pc = entry
    m.set_reg(cpu.RBX, 0x1122334455667788)
    m.set_reg(cpu.RSP, cpu.STACK)
    m.store(cpu.STACK, 8, cpu.RETURN_MARK)
    m.set_reg(cpu.RDI, a)
    m.set_reg(cpu.RSI, b)
    m.set_reg(cpu.RDX, int.from_bytes(data, "little") if owner == 8 else BUF)
    for j, byte in enumerate(data):
        m.store(BUF+j, 1, byte)
    for _ in range(5000):
        if m.pc == call:
            if not (m.get(cpu.RDX, 64) == owner):
                raise AssertionError()
            state = m.get(cpu.RDI, 64)
            if n != owner:  # synthetic length only for additional writer probes
                m.set_reg(cpu.RDX, n)
        if m.pc == call + 5:
            tail = int.from_bytes(data[n - n % 8:], "little")
            if not ([m.load(state+k, 8) for k in (48, 56, 64)] == [n, tail, n % 8]):
                raise AssertionError()
        try:
            m.step()
        except cpu.Done as stop:
            if not (stop.how == "ret" and {call, WRITER, call+5} <= m.seen):
                raise AssertionError()
            if not (m.get(cpu.RBX, 64) == 0x1122334455667788):
                raise AssertionError()
            if not (m.seen <= image.starts[owner] | image.starts[0]):
                raise AssertionError()
            return m.get(cpu.RAX, 64), m.seen
    raise AssertionError("step limit")


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    image = Image()
    seen = set()
    cases = []
    answers = []
    for a, b in [(1, 2), (0, 0), (cpu.U64, 1 << 63), (0x76543210, cpu.U64)]:
        for n in [*range(33), 63, 64, 65, 247, 248, 249, 254, 255, 256, 257, 263, 264]:
            data = bytes((j * 197 + a + 13) % 256 for j in range(n))
            result, trace = observe(image, a, b, data)
            seen.update(trace)
            cases.append(f"{a} {b} {data.hex()}\n")
            answers.append(f"{result:016x}")
            if a == 1 and n in (8, 16, 20, 255, 256, 257):
                print(f"seeds=1,2 n={n} RAX={result:#018x}")
    baseline_count = len(cases)
    for n in (16, 20):
        for bit in range(8*n):
            data = (1 << bit).to_bytes(n, "little")
            result, trace = observe(image, 0, 0, data)
            seen.update(trace)
            cases.append(f"0 0 {data.hex()}\n")
            answers.append(f"{result:016x}")
    for n, starts in image.starts.items():
        print(f"visited {OWNERS[n][0]:#x} {len(starts & seen)}/{len(starts)}")
    print("RAX stream sha256", hashlib.sha256("\n".join(answers).encode()).hexdigest())
    crate = ROOT / "src/node115-u64-key-hash"
    rust = ["rustc", "+1.95.0"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        lib = Path(tmp) / "libhash.rlib"
        exe = Path(tmp) / "driver"
        for opt in ("0", "3"):
            flags = rust + ["--edition=2021", "-C", "opt-level="+opt, "-C", "overflow-checks=yes"]
            subprocess.run(flags + ["--crate-type=rlib", "--crate-name=hash", crate / "fresh.rs",
                                    "-o", lib], check=True)
            subprocess.run(flags + [HERE / "driver.rs", "--extern", f"hash={lib}", "-o", exe],
                           check=True)

            def run(rows):
                return subprocess.check_output([exe], input="".join(rows), text=True).splitlines()

            got = run(cases)
            if not (got == answers):
                raise AssertionError()
            # Corrupt the last byte of the four-byte residual at the driver boundary.
            bad = [row[:-3] + f"{int(row[-3:], 16) ^ 128:02x}\n"
                   for row in cases[:baseline_count] if len(row.split()[-1]) == 40]
            expected = [v for row, v in zip(cases[:baseline_count], answers) if len(row.split()[-1]) == 40]
            changed = run(bad)
            if not (len(changed) == len(expected) == 4):
                raise AssertionError()
            if not (all(x != y for x, y in zip(changed, expected))):
                raise AssertionError()
            print(f"opt{opt} {len(got)} matches (300 native-length, {len(got)-300} synthetic), "
                  f"4/4 corrupt tails rejected, first {expected[0]} -> {changed[0]}")


if __name__ == "__main__":
    main()
