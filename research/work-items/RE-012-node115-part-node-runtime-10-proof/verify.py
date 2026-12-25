"""Static node #115 deadline comparison. Only the local Rust probe runs."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import unpack
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
MAX = (1 << 63) - 1
MASK = (1 << 64) - 1


def check(condition, label):
    if not condition:
        raise ValueError(label)


def inspect(elf):
    def read(va, n):
        elf.stream.seek(next(elf.address_offsets(va, n)))
        return elf.stream.read(n)

    # .eh_frame pcrel sdata4, fixed records from the indexed CIEs.
    code = {}
    for fde, start, end, blocks in [
        (0x117c598, 0x2aeaef0, 0x2af0654, [(0x2af015f, 0x2af0182)]),
        (0x116fce4, 0x2a90a50, 0x2a90e0b, [(0x2a90c45, 0x2a90c57)]),
        (0x13d4374, 0x5cf2150, 0x5cf22e9,
         [(0x5cf2150, 0x5cf2217), (0x5cf222e, 0x5cf2277), (0x5cf22a0, 0x5cf22b9)]),
        (0x13cc9e0, 0x5c842e0, 0x5c843a9, [(0x5c842e0, 0x5c84310)]),
    ]:
        size, cie, delta, span = unpack("<IIiI", read(fde, 16))
        check(size >= 12 and fde + 4 - cie in (0xca6ed8, 0x103d604)
              and fde + 8 + delta == start and span == end - start, "FDE")
        print(f"FDE {fde:x} {start:x}..{end:x}")
        for lo, hi in blocks:
            check(start <= lo < hi <= end, "outside FDE")
            for i in MD.disasm(read(lo, hi-lo), lo):
                code[i.address] = i
                print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
                lo += i.size
            check(lo == hi, "partial decode")

    for pc, dest in [(0x2af017d, 0x2a90a50), (0x5cf216f, 0x5c842e0),
                     (0x5cf21b6, 0x5c842e0)]:
        i = code[pc]
        check(i.mnemonic == "call" and i.operands[0].imm == dest, "call")
    rel = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_offset"] in (0x64e13a0, 0x64e1248)}
    for pc, slot in [(0x2a90c51, 0x64e13a0), (0x5c842ed, 0x64e1248)]:
        i = code[pc]
        check(i.mnemonic == "call" and pc+i.size+i.disp == slot, "GOT")
    r = rel[0x64e13a0]
    check(r["r_info_type"] == 8 and r["r_addend"] == 0x5cf2150, "sleep")
    r = rel[0x64e1248]
    name = elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
    check(r["r_info_type"] == 6 and name == "clock_gettime", "clock")
    print("64e13a0 RELATIVE 5cf2150; 64e1248 GLOB_DAT", name)
    for pc, op, dest in [(0x5cf2185, "jne", 0x5cf21b1), (0x5cf2192, "jb", 0x5cf222e),
                         (0x5cf21af, "je", 0x5cf222e), (0x5cf21c5, "jo", 0x5cf22a0),
                         (0x5cf21d3, "jb", 0x5cf21e4), (0x5cf21d8, "jo", 0x5cf22a0),
                         (0x5cf2215, "jne", 0x5cf2261), (0x5cf225f, "je", 0x5cf2289)]:
        check(code[pc].mnemonic == op and code[pc].operands[0].imm == dest, "CFG")
    msg = read(0x5cf22a7 + code[0x5cf22a0].disp, code[0x5cf22ae].operands[1].imm)
    check(msg == b"overflow when adding duration to instant", "panic")
    print(msg.decode())
    unit = code[0x5cf218c].operands[1].imm
    check(unit == code[0x5c842fc].operands[1].imm == 10**9, "clock range")
    return unit, bytes(code[0x5cf21be].bytes)


def signed(x):
    return (x & MAX) - (x & (MAX + 1))


def expected(case, unit, fallback):
    # ADD/SETO XOR SETS of duration, then INC/SETO on carry.
    s, ns, delay, frac, second, sub = case
    total = signed(s + delay)
    overflow = total != s + signed(delay)
    retry = overflow != (delay > MAX)
    ns += frac
    if ns >= unit:
        retry |= total == MAX
        total = signed(total + 1)
        ns -= unit
    if not retry:
        return f"1 {total} {ns}"
    if second + fallback > MAX:
        return "2 overflow"
    return f"2 {second + fallback} {sub}"


def compare(unit, raw):
    cases = list(product([-MAX-1, -1, 0, 12, MAX-1, MAX], [0, 1, unit-1],
                         [0, 1, 29, MAX, MAX+1, MASK], [0, 1, unit-1],
                         [17, MAX-946080000, MAX-946079999], [113]))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        exe = Path(tmp) / "probe"
        source = Path(tmp) / "probe.rs"
        source.write_text(PROBE)
        build = Path(tmp) / "target"
        subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--locked",
                        "--offline", "--release", "-j2", "--manifest-path",
                        "src/node115-restart-delay/Cargo.toml", "--target-dir",
                        build], check=True)
        release = build / "release"
        lib = release / "libnode115_restart_delay.rlib"
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", source,
                        "--extern", f"node115_restart_delay={lib}",
                        "-L", f"dependency={release / 'deps'}", "-o", exe], check=True)
        inputs = "".join(" ".join(map(str, c))+"\n" for c in cases)
        out = subprocess.check_output([exe], input=inputs, text=True).splitlines()
    check(len(out) == len(cases), "output count")

    def mismatches(data):
        i = next(MD.disasm(data, 0x5cf21be))
        check(i.mnemonic == "add" and i.reg_name(i.operands[0].reg) == "r15", "retry")
        fallback = i.operands[1].imm
        return sum(expected(c, unit, fallback) != o for c, o in zip(cases, out))

    failures = mismatches(raw)
    print("Rust vs flag model", len(cases), "mismatches", failures,
          Counter("overflow" if "overflow" in o else o[0]+" read(s)" for o in out))
    check(failures == 0, "comparison")
    damaged = bytearray(raw)
    damaged[3] ^= 1
    failures = mismatches(bytes(damaged))
    print("corrupt 5cf21be", raw.hex(), "->", damaged.hex(), "mismatches", failures)
    check(failures > 0, "undetected mutation")


PROBE = """
use node115_restart_delay::{ClockTime, Deadline, WaitPlan};
use std::{io, time::Duration};
fn main() {
    for line in io::stdin().lines() {
        let line = line.unwrap();
        let mut v = line.split_whitespace().map(|x| x.parse::<i128>().unwrap());
        let mut take = || v.next().unwrap();
        let a = ClockTime::new(take() as i64, take() as u32).unwrap();
        let d = Duration::new(take() as u64, take() as u32);
        let b = ClockTime::new(take() as i64, take() as u32).unwrap();
        let mut samples = [a, b].into_iter();
        let result = WaitPlan::Timer(d).deadline(|| samples.next().unwrap());
        let reads = 2 - samples.len();
        match result {
            Deadline::At(t) => println!("{reads} {} {}", t.parts().0, t.parts().1),
            Deadline::InstantOverflow => println!("{reads} overflow"),
            _ => unreachable!(),
        }
    }
}
"""

if __name__ == "__main__":
    check(sha256(TARGET.read_bytes()).hexdigest() == DIGEST, "target")
    print("RE-012 #3927 Linux x86-64 node #115", DIGEST)
    print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
    with TARGET.open("rb") as f:
        compare(*inspect(ELFFile(f)))
