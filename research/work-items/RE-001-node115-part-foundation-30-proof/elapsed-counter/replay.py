"""RE-001 #3906. Static wait accounting and independent Rust comparison."""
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
            if not (cases[key] == actual):
                raise AssertionError((key, cases[key], actual))
    print("Rust matched", len(cases), "distinct inputs")


def check(ins, site):
    wait, alt, scale, cmp_call, branch, sub, add = site
    join = wait + 5
    if not (v.dest(ins[wait]) == 0x63F17F0 and v.dest(ins[alt]) == 0x63F17E0):
        raise AssertionError()
    if not (ins[alt + 5].mnemonic == "jmp" and v.dest(ins[alt + 5]) == join):
        raise AssertionError()
    if not (ins[branch].mnemonic == "jle" and v.dest(ins[branch]) == add + 5):
        raise AssertionError()
    if not (ins[branch - 2].op_str == "eax, eax"):
        raise AssertionError()
    if not ([v.dest(i) for a, i in ins.items() if join <= a <= add and i.mnemonic == "call"] == [
        0x63F1440, 0x63BFB70, 0x63BFC00, 0x63BFC40, 0x63BFC20]):
        raise AssertionError()
    if not (v.dest(ins[cmp_call]) == 0x63BFC00 and v.dest(ins[sub]) == 0x63BFC40):
        raise AssertionError()
    if not (ins[scale].operands[-1].imm == 1000):
        raise AssertionError()
    if not (ins[0x63BFC0F].mnemonic == "setb"):
        raise AssertionError()
    if not (ins[0x63BFC15].mnemonic == "sbb"):
        raise AssertionError()
    if not (ins[0x63BFC47].mnemonic == "sub" and ins[0x63BFC27].mnemonic == "add"):
        raise AssertionError()
    if not ({wait, alt, join, add} <= v.reachable(ins)):
        raise AssertionError()
    if not (add not in v.reachable(ins, branch)):
        raise AssertionError()


print("RE-001 #3906 #115", v.SHA, v.cs.__version__, v.elftools.__version__)
with v.TARGET.open("rb") as stream:
    if not (hashlib.sha256(stream.read()).hexdigest() == v.SHA):
        raise AssertionError()
    elf = v.ELFFile(stream)
    v.FDE.extend([(0x1037D70, 0x63BFC00, 25), (0x1037D84, 0x63BFC20, 11),
                  (0x1037DAC, 0x63BFC40, 11)])
    ins = v.decode(elf)
    for a, name in [(0x63F1440, "gettimeofday"), (0x63F17E0, "pthread_cond_wait"),
                    (0x63F17F0, "pthread_cond_timedwait")]:
        if not (v.imported(elf, a) == name):
            raise AssertionError()

for lo, end in [(0x6367F76, 0x6367FA9), (0x636803B, 0x6368084), (0x636812D, 0x636817F),
                (0x63681F0, 0x636826E), (0x63685A7, 0x63685C6), (0x6368683, 0x63686CC),
                (0x6368769, 0x63687C2), (0x636893C, 0x63689B0)]:
    for a, i in ins.items():
        if lo <= a < end:
            v.show(i)

m = v.MASK
samples = [(0, 0), (0, 1), (0, 999999), (1, 0), (m, 0), (m, m),
           (9223372036, 854775), (9223372036, 854776), (18446744073, 709551),
           (18446744073, 709552)]
cases = {}
for site, starts in [
    ((0x636812D, 0x6368264, 0x6368146, 0x636815C, 0x6368163, 0x636816B, 0x636817A),
     (0x6368070, 0x6368225)),
    ((0x6368769, 0x63689A6, 0x636877F, 0x636879F, 0x63687A6, 0x63687AE, 0x63687BD),
     (0x63686B8, 0x6368971)),
]:
    check(ins, site)
    for a, offset in [(site[4], 0), (site[6], 1), (0x63BFC0F, 1)]:
        raw = ins[a].bytes.copy()
        raw[offset] ^= 1
        bad, = v.MD.disasm(bytes(raw), a)
        try:
            check({**ins, a: bad}, site)
        except AssertionError:
            print("rejected", hex(a), raw.hex(), bad.mnemonic, bad.op_str)
        else:
            raise AssertionError(a)

    def word(pair, scale):
        if not (ins[scale].mnemonic == "imul" and v.dest(ins[scale + (21 if scale == 0x636877F else 11)]) == 0x63BFB70):
            raise AssertionError()
        return (pair[0] * ins[0x63BFB74].operands[-1].imm +
                pair[1] * ins[scale].operands[-1].imm) & m

    for start, total, first, last in itertools.product(starts, [0, 7, m-999, m], samples, samples):
        old, new = word(first, start), word(last, site[2])
        # cmp rdx,rcx / setb / cmp rcx,rdx / sbb eax,0 / test / jle
        eax = int(old < new) - int(new < old)
        result = total if eax <= 0 else (total + ((new - old) & m)) & m
        key = " ".join(map(str, (total, *first, *last)))
        if not (cases.setdefault(key, str(result)) == str(result)):
            raise AssertionError()
    print(hex(site[0]), "both pre-wait conversions agree")
compare(cases)
