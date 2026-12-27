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
        assert hashlib.sha256(self.data).hexdigest() == SHA
        print("RE-001 #3906 Linux x86-64 #115", SHA, "capstone", capstone.__version__)
        with path.open("rb") as f:
            elf = ELFFile(f)
            text = elf.get_section_by_name(".text")
            eh = elf.get_section_by_name(".eh_frame")
            bias = text["sh_addr"] - text["sh_offset"]
            assert eh["sh_addr"] == eh["sh_offset"] == 0xca6ed8
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.code = {}
        self.starts = {}
        for n, (lo, hi, fde, call) in OWNERS.items():
            size, cie, rel, extent = struct.unpack_from("<IIiI", self.data, fde)
            assert size >= 12 and fde + 4 - cie == eh["sh_addr"]
            assert fde + 8 + rel == lo and extent == hi - lo
            assert text["sh_addr"] <= lo < hi <= text["sh_addr"] + text["sh_size"]
            ins = list(md.disasm(self.data[lo-bias:hi-bias], lo))
            assert ins[-1].mnemonic == "ret" and ins[-1].address + ins[-1].size == hi
            self.starts[n] = {i.address for i in ins}
            assert [i.address for i in ins if i.mnemonic == "call"] == ([call] if call else [])
            print(f"FDE {fde:#x} [{lo:#x},{hi:#x}) {extent}B {len(ins)} instructions")
            for i in ins:
                a = i.address
                d = cpu.decode(self.data, a - bias, a)
                assert d.size == i.size
                self.code[a] = d
                if i.mnemonic.startswith("j"):
                    assert int(i.op_str, 16) in self.starts[n]
                if a == call:
                    assert int(i.op_str, 16) == d.target == WRITER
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
        assert bits == 64 and 1 < count < 64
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
            assert m.get(cpu.RDX, 64) == owner
            state = m.get(cpu.RDI, 64)
            if n != owner:  # synthetic length only for additional writer probes
                m.set_reg(cpu.RDX, n)
        if m.pc == call + 5:
            tail = int.from_bytes(data[n - n % 8:], "little")
            assert [m.load(state+k, 8) for k in (48, 56, 64)] == [n, tail, n % 8]
        try:
            m.step()
        except cpu.Done as stop:
            assert stop.how == "ret" and {call, WRITER, call+5} <= m.seen
            assert m.get(cpu.RBX, 64) == 0x1122334455667788
            assert m.seen <= image.starts[owner] | image.starts[0]
            return m.get(cpu.RAX, 64), m.seen
    raise AssertionError("step limit")


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7', 'FDE 0xef9fa4 [0x47172c0,0x4717433) 371B 91 instructions', '0x4717336 ba08000000 mov edx, 8', '0x471733b e860b4e7ff call 0x45927a0', 'FDE 0xef9fdc [0x47175b0,0x471771b) 363B 91 instructions', '0x471761c ba10000000 mov edx, 0x10', '0x4717624 e877b1e7ff call 0x45927a0', 'FDE 0xef9fc0 [0x4717440,0x47175ab) 363B 91 instructions', '0x47174ac ba14000000 mov edx, 0x14', '0x47174b4 e8e7b2e7ff call 0x45927a0', '0x47174be 48c1e738 shl rdi, 0x38', '0x47174c2 480b7c2438 or rdi, qword ptr [rsp + 0x38]', 'FDE 0xed66f8 [0x45927a0,0x4592977) 471B 141 instructions', '0x45927a1 48015730 add qword ptr [rdi + 0x30], rdx', '0x459289b 4183e107 and r9d, 7', '0x45928c0 4a8b1c06 mov rbx, qword ptr [rsi + r8]', '0x4592912 4183f904 cmp r9d, 4', '0x4592918 428b1406 mov edx, dword ptr [rsi + r8]', '0x459293f 440fb71408 movzx r10d, word ptr [rax + rcx]', '0x459295d 420fb63406 movzx esi, byte ptr [rsi + r8]', '0x459296d 48895738 mov qword ptr [rdi + 0x38], rdx', '0x4592971 4c894f40 mov qword ptr [rdi + 0x40], r9', 'seeds=1,2 n=8 RAX=0x2cec748fc1d07100', 'seeds=1,2 n=16 RAX=0xafb0bab76c0d7d1f', 'seeds=1,2 n=20 RAX=0x945f6e801a784e2a', 'seeds=1,2 n=255 RAX=0xbc47cb928759e623', 'seeds=1,2 n=256 RAX=0xdd84a755ad491d7b', 'seeds=1,2 n=257 RAX=0x06a3ceffcf7de020', 'visited 0x47172c0 91/91', 'visited 0x47175b0 91/91', 'visited 0x4717440 91/91', 'visited 0x45927a0 75/141', 'RAX stream sha256 4f42791b8c41b21dcc0393c87a074665937c5574812c350f4e3abbb365335507', 'rustc 1.95.0 (59807616e 2026-04-14)', 'opt0 468 matches (300 native-length, 168 synthetic), 4/4 corrupt tails rejected, first 945f6e801a784e2a -> 7d458de44ccf7492', 'opt3 468 matches (300 native-length, 168 synthetic), 4/4 corrupt tails rejected, first 945f6e801a784e2a -> 7d458de44ccf7492']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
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
            assert got == answers
            # Corrupt the last byte of the four-byte residual at the driver boundary.
            bad = [row[:-3] + f"{int(row[-3:], 16) ^ 128:02x}\n"
                   for row in cases[:baseline_count] if len(row.split()[-1]) == 40]
            expected = [v for row, v in zip(cases[:baseline_count], answers) if len(row.split()[-1]) == 40]
            changed = run(bad)
            assert len(changed) == len(expected) == 4
            assert all(x != y for x, y in zip(changed, expected))
            print(f"opt{opt} {len(got)} matches (300 native-length, {len(got)-300} synthetic), "
                  f"4/4 corrupt tails rejected, first {expected[0]} -> {changed[0]}")


if __name__ == "__main__":
    main()
