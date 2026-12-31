"""RE-001 #3906. Separate stored wake and timed argument."""
import hashlib
import itertools
from pathlib import Path
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as v


def compare(cases):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        lib = Path(tmp) / "libremainder.rlib"
        exe = Path(tmp) / "probe"
        rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
        sp.run(rust + ["--crate-type=rlib", "--crate-name=remainder",
                       "src/node115-billion-remainder/lib.rs", "-o", lib], check=True)
        sp.run(rust + ["--extern", f"remainder={lib}", HERE / "probe.rs", "-o", exe], check=True)
        result = sp.check_output([exe], text=True, input="\n".join(cases)).splitlines()
        for key, actual in zip(cases, result, strict=True):
            assert cases[key] == actual, (key, cases[key], actual)
    print("Rust matched", len(cases), "distinct inputs", flush=True)


def verify_clock(elf):
    addr = 0x1037E28
    raw = v.read(elf, ".eh_frame", addr, 16)
    length, back, delta, size = v.struct.unpack("<IIiI", raw)
    start = addr + 8 + delta
    assert length >= 12 and addr + 4 - back == 0xCA6ED8
    assert (start, size) == (0x63BFCF0, 92)
    print(f"fde {addr:x} {raw.hex()} {start:x}+{size}", flush=True)
    body = v.read(elf, ".text", start, size)
    clock = {i.address: i for i in v.MD.disasm(body, start)}
    assert sum(i.size for i in clock.values()) == size
    for i in clock.values():
        v.show(i)
    load = clock[0x63BFD0A]
    data = load.address + load.size + load.disp
    initial = v.read(elf, ".rodata", data, 8)
    assert data == 0xB9E838 and initial == bytes(8)
    print("rodata", hex(data), initial.hex(), flush=True)
    assert v.imported(elf, 0x63F0B10) == "clock_gettime"
    assert v.imported(elf, 0x63F0D70) == "__stack_chk_fail"
    return clock


def check(ins, site, gate, read, cmp, flag, store, alt_store):
    _, branch, floor, move, copy, _, wait, alt = site
    assert ins[branch].mnemonic == "je"
    assert ins[move].mnemonic == ("cmovae" if move == 0x636809D else "cmovb")
    assert ins[floor].operands[-1].imm == 100_000_000
    assert [v.dest(i) for a, i in ins.items() if branch < a < copy and i.mnemonic == "call"] == [
        0x63BFCF0, 0x63BFC30, 0x63BFB90, 0x63BFB60]
    assert v.dest(ins[gate]) == 0x63BFCF0 and v.dest(ins[read]) == 0x63BFB90
    assert ins[cmp].operands[-1].imm & v.MASK == v.MASK
    assert ins[flag].mnemonic == "sete"
    assert v.dest(ins[store]) == v.dest(ins[alt_store]) == 0x63BFB60
    assert [v.dest(i) for a, i in ins.items()
            if v.dest(ins[branch]) <= a < alt and i.mnemonic == "call"] == [0x63BFB60]
    assert wait not in v.reachable(ins, gate) and alt in v.reachable(ins, gate)
    assert ins[0x63BFD17].operands[-1].imm == 6
    assert v.dest(ins[0x63BFD1C]) == 0x63F0B10
    assert ins[0x63BFD21].operands[-1].imm == 1_000_000_000
    assert ins[0x63BFD29].op_str == "rdx, qword ptr [rsp + 8]"
    assert ins[0x63BFD2E].op_str == "qword ptr [rbx], rdx"
    assert v.dest(ins[0x63BFD3F]) == 0x63BFD47
    assert v.dest(ins[0x63BFD47]) == 0x63F0D70


print("RE-001 #3906 #115", v.SHA, v.cs.__version__, v.elftools.__version__, flush=True)
with v.TARGET.open("rb") as stream:
    assert hashlib.sha256(stream.read()).hexdigest() == v.SHA
    elf = v.ELFFile(stream)
    v.FDE.append((0x1037D20, 0x63BFB90, 8))
    ins = v.decode(elf)
    ins.update(verify_clock(elf))
    for a, name in [(0x63F1440, "gettimeofday"), (0x63F17E0, "pthread_cond_wait"),
                    (0x63F17F0, "pthread_cond_timedwait")]:
        assert v.imported(elf, a) == name
for a, i in ins.items():
    if 0x6367F3D <= a < 0x6367F74 or 0x6368603 <= a < 0x636861E:
        v.show(i)

cases = {}
m = v.MASK
for site, extra in zip(v.SITES, [
    (0x63680A4, 0x63680BE, 0x63680C3, 0x63680CA, 0x63680DF, 0x6368254),
    (0x63686E8, 0x6368702, 0x636870E, 0x6368715, 0x6368721, 0x6368999),
], strict=True):
    v.check_site(ins, site)
    check(ins, site, *extra)
    for a, offset in [(extra[0], 1), (extra[3], 2 if site == v.SITES[0] else 1),
                      (0x63BFD17, 1), (0x63BFD21, 4)]:
        raw = ins[a].bytes.copy()
        raw[offset] ^= 1
        bad, = v.MD.disasm(bytes(raw), a)
        try:
            check({**ins, a: bad}, site, *extra)
        except AssertionError:
            print("rejected", hex(a), raw.hex(), bad.mnemonic, bad.op_str, flush=True)
        else:
            raise AssertionError(a)

    _, branch, floor, move, *_ = site
    limit = ins[floor].operands[-1].imm
    sentinel = ins[branch - 4].operands[-1].imm & m
    billion = ins[0x63BFD21].operands[-1].imm
    for wall, clock, delay in itertools.product(
        [(0, 0), (1, 999999), (7, 900000), (m, m)],
        [(0, 0), (0, 1), (0, 2), (1, 999999999), (18446744073, 609551615), (m, m)],
        [0, 1, limit-1, limit, limit+1, 1 << 63, m-2, m-1, m]
    ):
        if delay == sentinel:
            stored, timespec = m, "none"
        else:
            if ins[move].mnemonic == "cmovae":
                interval = delay if delay >= limit else limit
            else:
                interval = limit if delay < limit else delay
            stored = (clock[0] * billion + clock[1] + interval) & m
            end = (wall[0] * ins[0x63BFB74].operands[-1].imm +
                   wall[1] * ins[branch-0x14].operands[-1].imm + interval) & m
            timespec = "%d %d" % divmod(end, billion)
        flag = int(stored == (ins[extra[2]].operands[-1].imm & m))
        key = " ".join(map(str, (*wall, *clock, delay)))
        result = f"{stored} {flag} {timespec}"
        assert cases.setdefault(key, result) == result
print("finite collision", cases[f"0 0 0 1 {m-1}"], flush=True)
print("untimed", cases[f"0 0 0 1 {m}"], flush=True)
compare(cases)
