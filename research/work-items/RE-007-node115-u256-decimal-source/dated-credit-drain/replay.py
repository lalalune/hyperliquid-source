"""RE-004 #3908 static caller and ring path checks. No target execution."""
from pathlib import Path
import hashlib
import subprocess as sp
import tempfile

import capstone

packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
b = target.read_bytes()
sha = hashlib.sha256(b).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", sha, capstone.__version__, sp.check_output(["rustc", "-V"], text=True).strip())
for opt, keys in [
    ("-wf", "2c71eb0 5486720 54897e0 2dcfda0 4de3d10 16290d0 1680bd0 43bbbf0 4524e40"),
    ("-rW", "64e0aa0 64df770 64e64d8 64e4ea8 6487460"),
]:
    lines = sp.check_output(["readelf", opt, target], text=True).splitlines()
    for key in keys.split():
        token = ("pc=" if opt == "-wf" else "") + key.zfill(16)
        line, = [s for s in lines if token in s]
        print(line)
msg = b[0x465a95:0x465ab7]
print("465a95", msg.hex(), msg)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

def cut(lo, hi, compact=False):
    code = b[lo-4096:hi-4096]
    ins = list(md.disasm(code, lo))
    assert sum(i.size for i in ins) == len(code), hex(lo)
    if compact:
        print(hex(lo), hex(hi), code.hex())
    else:
        for i in ins:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    return ins

def rip(i):
    return i.address+i.size+i.disp

def constants(ins):
    assert ins[0].op_str == "al, 2"
    assert ins[3].mnemonic == ins[7].mnemonic == "cmove"
    return tuple(ins[j].operands[1].imm for j in (1, 2, 5, 6))

for load, mode, dispatch, ring, end, panic, pop in [
    (0x2c73518, 0x2c7367e, 0x2c738de, 0x2c73ab4, 0x2c73bbf, 0x2c7477e, 0x2dcfda0),
    (0x5487f4e, 0x54880b5, 0x5488313, 0x54884e4, 0x54885f3, 0x548941c, 0x4de3d10),
    (0x548b087, 0x548b1f9, 0x548b453, 0x548b624, 0x548b733, 0x548c518, 0x4de3d10),
]:
    pre = cut(load, mode, True)
    print(pre[0].mnemonic, pre[0].op_str)
    assert not any(set(i.regs_access()[1]) & {capstone.x86.X86_REG_EAX, capstone.x86.X86_REG_RAX,
                    capstone.x86.X86_REG_AL, capstone.x86.X86_REG_AX} or i.mnemonic == "call" for i in pre[1:])
    setup = cut(mode, mode+48)
    small, large, low, high = constants(setup)
    assert (small, large, low, high) == (2, 30, 3, 38)
    loop = setup[-1].operands[0].imm
    cut(mode+48, loop+0x19)
    branch = cut(dispatch, dispatch+0x35)[-1]
    assert branch.mnemonic == "jne" and branch.operands[0].imm == ring
    body = cut(ring, end)
    calls = [i for i in body if i.mnemonic == "call"]
    assert [i.operands[0].imm for i in calls if not i.disp] == [pop]
    assert sorted(rip(i) for i in calls if i.disp) == [0x64e0aa0, 0x64e4ea8, 0x64e64d8]
    assert sum(i.op_str == hex(panic) for i in body) == 2
    assert rip(cut(panic, panic+27)[0]) == 0x465a95

for pair in [(0x2dcfda0,0x2dcfdc3), (0x2dcfe93,0x2dcfedc), (0x2dcff45,0x2dcff4c),
             (0x2dd0022,0x2dd0039), (0x4de3d10,0x4de3d33), (0x4de3dbe,0x4de3e0a),
             (0x4de3ee2,0x4de3ef9)]:
    cut(*pair)

maximum = 2**64-1
with tempfile.TemporaryDirectory() as tmp:
    for opt in ("0", "3"):
        exe = tmp + "/drain"
        sp.run(["rustc", "--edition=2024", "-Copt-level="+opt, packet/"check.rs", "-o", exe], check=True)
        lines = sp.check_output([exe], text=True).splitlines()
        assert len(lines) == 256*11*6
        failed = carries = drains = wrong_threshold = wrong_end = 0
        for line in lines:
            mode, n, case, *got = map(int, line.split())
            count, threshold = (small, low) if mode == 2 else (large, high)
            bad = case == 4 and n > 0
            take = count if n >= threshold and not bad else 0
            old = [0, 7, maximum-1, 1, 9, maximum][case]
            values = [i if case else 0 for i in range(1,n+1)]
            dates = [0 if case == 3 and i == 1 else 100+i for i in range(1,n+1)]
            prefix = [v for d,v in zip(dates[:take], values) if d]
            wide = [old+sum(prefix[:j+1]) for j in range(len(prefix))]
            overflow = sum(x > maximum for x in wide) if case else 0
            total = min(maximum,old+sum(prefix))
            expected = [2 if bad else int(total != 0), 0 if bad else total, old if bad else 0,
                        overflow, dates[-1] if n else 0, 1-n if n else 0,
                        n-take, dates[take] if n else 0, sum(values[take:])]
            assert expected == got, (line, expected)
            failed += bad
            carries += overflow
            drains += bool(take)
            wrong_threshold += bool(take and n == threshold)
            wrong_end += bool(take and sum(values[take:]) != sum(values[:n-take]))
        assert wrong_threshold and wrong_end
        print("opt", opt, "matches", len(lines), "date failures", failed, "drains", drains,
              "carry events", carries, "strict threshold errors", wrong_threshold, "back-pop sum errors", wrong_end)
