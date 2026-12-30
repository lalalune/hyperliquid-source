"""Join admission and resume in a single static dispatcher frame."""
from pathlib import Path
from collections import Counter
import runpy
import struct
import subprocess

here = Path(__file__).resolve().parent
base = here.parent
p = runpy.run_path(str(base/"resume-payload/check.py"))
ctx, o, src, d, x = (p[k] for k in ("ctx", "o", "src", "d", "x"))
root = o.root
line, = [l for l in ctx["rel"].splitlines() if l.startswith("00000000064dfb50 ")]
assert "GLOB_DAT" in line and "memcmp@" in line
print(line, "permissions", o.sha((o.base/"subdeployers.rs").read_bytes()))
members = base/"admission-membership"
fixture = runpy.run_path(str(members/"fixture.py"))["fixture"]
(root/"permissions.rs").write_bytes((o.base/"subdeployers.rs").read_bytes())
gate = base/"admission-gate"
code = p["new"].replace((o.src/"resume_owner.rs").read_text(encoding="utf-8"), (o.src/"resume_pair.rs").read_text(encoding="utf-8"))
assert "fn resolve_pair" in code
code += "\nmod permissions;\n"
for part in ("admission_row", "admission_gate", "admission_permission", "admission_resume"):
    fragment = o.src/(part+".rs")
    print(part, o.sha(fragment.read_bytes()))
    code += fragment.read_text(encoding="utf-8")
code += "fn main()"+p["main"].split("        let mut called = false;")[0].replace("chunks_exact(109)", "chunks_exact(112)")
code += "        let owner ="+(gate/"observe.rs").read_text(encoding="utf-8").split("        let owner =")[1].split("        let decision")[0]
code += (members/"grants.rs").read_text(encoding="utf-8")+(here/"observe.rs").read_text(encoding="utf-8")+"    }\n}\n"
args = [*p["parent"]["build"]["args"], "-L", root]
for va in (0x2c66560, 0x469e170, 0x35bf6c0, 0x4552d70, 0x2c4fa30, 0x2bee530):
    raw, _ = o.body(va)
    print(hex(va), hex(d.fdes[va]), raw.hex())
cases = [struct.pack("<BBB HBB", state, pdi, owner, tag, 7, len(key))+key.ljust(102, b"\0")+bytes([pos, layout, mode])
         for key in [b"a:Y", b"a:X", b"a:X:Y", b"a:"+b"\xc3\xa9"*49]
         for pdi in range(2) for owner in [0, 1, 13, 25]
         for tag in (0x1a2, 0x11a, 0xc5) for layout in range(2)
         for state, pos, mode in [(0,20,0), (0,19,2), (0,19,3), (1,19,2)]]
inputs = b"".join(cases)


def replay(patches=None, extend=None):
    m = d.machine(patches)
    mem, step = m.memory, m.step
    action, sp = ctx["action"], d.sp
    records, visited = [], set()

    class Done(Exception):
        pass

    def enter(ins):
        assert ins.va == 0x2c48f3c
        r = m.regs
        schema = d.out+0xf00
        mem.write(d.rows+0x510+0x4a0, 8, schema)
        mem.copy(schema, d.out+0x900, 24)
        caller = bytearray([case[2]]*20)
        mem.put_bytes(schema+0x70, caller)
        if case[109] < 20:
            caller[case[109]] ^= 1
        mem.put_bytes(d.out+0x390, caller)
        mem.write(action, 1, 3)
        mem.put_bytes(sp+0x2bc, bytes([0xde])*20)
        r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX] = d.out, d.owner, d.out+0x390, action
        r[x.RSP] = sp+0x778
        m.real.add(0x2c66560)
        fixture(d, visited, m, schema, caller, case)
        charged = bytearray(21)
        held = bytearray([1]*24)

        def stake(cpu):
            assert r[x.RSI] == d.owner and not any(charged)
            charged[:] = bytes([r[x.RCX]])+mem.bytes_at(r[x.RDX], 20)
            mem.put_bytes(r[x.RDI], case[3:5]+bytes(110))

        def remove(cpu):
            row, off = divmod(r[x.RDI]-d.rows, 0x510)
            key = mem.read(r[x.RSI], 8)
            assert off == 0x4c8 and row in (0, 1) and key//10000 < 2 and key%10000 < 6
            idx = row*12+key//10000*6+key%10000
            r[x.RAX], held[idx] = held[idx], 0

        m.calls.update({0x2c59480: stake, 0x243fb20: remove, 0x44e0810: lambda cpu: None})
        finish = extend(m, held) if extend else None
        pc = 0x2c47660
        for _ in range(5000):
            if pc in (0x2c483eb, 0x2c4aaf4, 0x2c4c3fe):
                assert r[x.RSP] == sp
                if finish:
                    finish()
                early = r[x.R13] & 65535 if pc == 0x2c483eb else 0
                outer = 0 if early else mem.read(d.out, 1)
                nested = mem.read(d.out+16, 2) if outer == 15 else 0
                records.append(struct.pack("<H", early)+charged+struct.pack("<BH", outer, nested)+held)
                raise Done
            if pc not in m.cache:
                m.cache[pc] = x.decode(m.read_code, pc)
            pc = step(m.cache[pc])
        raise AssertionError(hex(pc))

    m.step = enter
    for case in cases:
        try:
            ctx["oracle"](m, case[:109])
        except Done:
            continue
        raise AssertionError("missing exit")
    if not patches:
        for pc, ins in sorted(m.cache.items()):
            if 0x2c47660 <= pc < 0x2c4d2e9 or extend:
                print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
        print("outcomes", Counter((r[:3]+r[23:26]).hex() for r in records))
    return b"".join(records)


def compare(source, name, expected):
    src.write_text(source, encoding="utf-8")
    exe = root/name
    o.run(*args, "-o", exe)
    got = subprocess.run([exe], input=inputs, check=True, capture_output=True).stdout
    print(name, o.sha(src.read_bytes()), o.sha(got), different(got, expected))
    return got


def different(a, b):
    assert len(a) == len(b) == 50*len(cases)
    return sum(a[i:i+50] != b[i:i+50] for i in range(0,len(a),50))


expected = replay()
print("cases", len(cases), o.sha(inputs), "target", o.sha(expected))
assert compare(code.replace("coin, charged, stake", "coin, caller, stake"), "caller", expected) != expected
assert compare(code, "joined", expected) == expected
for at, old, new in [(0x2c4fa86, 4, 3), (0x2c4aa46, 0x75, 0x74)]:
    assert d.machine().read_code(at, 1)[0] == old
    count = different(expected, replay({at:new}))
    print("mutation", hex(at), count)
    assert count
