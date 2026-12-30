"""Replay selector 4 through collection, table products, sum and account comparison."""
from pathlib import Path
import inspect
import runpy
import struct
from collections import Counter

here = Path(__file__).resolve().parent
base = here.parent
t = runpy.run_path(str(base/"admission-tree/check.py"))
p, tree, d, x, o, ctx = (t[k] for k in ("p","tree","d","x","o","ctx"))
gate, collector, amount, counter = 0x2c59480, 0x235a050, 0x294ceb0, 0x2c58c70
for va in (gate, collector, amount):
    print("FDE", hex(va), hex(d.fdes[va]), o.body(va)[0].hex())
for slot in (0x64e7b50, 0x64e4ea8):
    line, = [l for l in ctx["rel"].splitlines() if l.startswith(f"{slot:016x} ")]
    print(line)
mem = d.machine().memory
table = []
for i in range(4):
    addr = 0x602d1c + struct.unpack("<i", mem.bytes_at(0x602d1c+4*i, 4))[0]
    table.append(struct.unpack("<4Q", mem.bytes_at(addr, 32)))
    print(hex(addr), table[-1])

# Reuse the parent's fixture and exits. Replace the reply callback with
# observation at gate entry. Keep the original memory and return stack.
env = dict(p["replay"].__globals__)
body = inspect.getsource(p["replay"])
body = body[:body.index("        def stake(")]+body[body.index("        def remove("):]
body = body.replace("0x2c59480: stake, ", "").replace("extend(m, held)", "extend(m, held, case)")
body = body.replace("            pc = step", """            if pc == 0x2c59480:
                assert r[x.RSI] == d.owner and r[x.RCX] == 4
                charged[:] = bytes([r[x.RCX]])+mem.bytes_at(r[x.RDX], 20)
            pc = step""")
assert "stake," not in body
exec(body, env)
replay = env["replay"]
stats = Counter()


def stake(m, held, case):
    finish = tree(m, held)
    mem = m.memory
    m.real.update([gate, collector, amount])
    chain, profile = case[3:5]
    mem.write(d.owner+0xb9a, 1, chain)
    funds = int.from_bytes(case[112:120], "little")
    vector = d.out+0x1f80
    alloc, free = m.slots[0x6355830], m.slots[0x635de30]
    events = []

    def allocate(cpu):
        if cpu.regs[x.RDI] != 32:
            return alloc(cpu)
        events.append("alloc")
        cpu.regs[x.RAX] = vector

    def release(cpu):
        if cpu.regs[x.RDI] != vector:
            return free(cpu)
        assert cpu.regs[x.RSI] == 32
        events.append("free")

    def units(cpu):
        r = cpu.regs
        arm = r[x.RDI]
        assert r[x.RSI] == d.owner and r[x.RCX] == 0
        assert mem.bytes_at(r[x.RDX], 20) == bytes([case[2]])*20
        events.append(arm)
        r[x.RAX] = (1, profile&1, profile>>1&1, profile>>2&1)[arm]

    def balance(cpu):
        r = cpu.regs
        assert r[x.RDI] == d.owner+0xd88 and r[x.RDX] == 0
        assert mem.bytes_at(r[x.RSI], 20) == bytes([case[2]])*20
        assert events == [0, "alloc", 1, 2, 3, "free"]
        events.append("balance")
        stats["balance"] += 1
        r[x.RAX], r[x.RDX], cpu.keep_rdx = int(profile < 8), funds, True

    m.calls.update({counter: units, 0x29ec3c0: lambda cpu: None})
    mem.statics.update({0x64e7b50: 0x64e7b50, 0x64e4ea8: 0x64e4ea8})
    m.slots.update({0x6355830: allocate, 0x635de30: release, 0x64e7b50: balance})

    def verify():
        assert not events or events[-1] == "balance", events
        finish()
    return verify


def fixtures():
    for c in t["original"]:
        if c[2] != 13 or c[3:5] != b"\xa2\x01" or c[6] != 3 or c[7:10] != b"a:X":
            continue
        for chain in range(4):
            for mask in range(8):
                total = table[0][chain]+sum(table[i+1][chain] for i in range(3) if mask>>i&1)
                for j, funds in enumerate((total-1, total, total+1, 2**64-1)):
                    yield c[:3]+bytes([chain, mask+8*(j==3), mask%6])+c[6:]+struct.pack("<Q", funds)


def check(inputs, source, extend, patch):
    cases = p["cases"]
    cases[:] = inputs
    env["inputs"] = b"".join(cases)
    p["compare"].__globals__["inputs"] = env["inputs"]
    expected = replay(extend=extend)
    print("cases", len(cases), o.sha(env["inputs"]), "target", o.sha(expected), stats)
    assert p["compare"](source, "funded", expected) == expected
    bad = replay(patch, extend)
    delta = p["different"](bad, expected)
    print("mutation", patch, delta)
    assert delta
    return expected


lib = Path("work/ex3920/debug")
p["args"].extend(["--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps"])
for file in (o.src/"admission_stake.rs", Path("src/exchange/src/stake_requirement.rs"), Path("src/exchange/Cargo.lock")):
    print(file.name, o.sha(file.read_bytes()))
code = t["source"].replace("chunks_exact(112)", "chunks_exact(120)")
code = code[:code.index("        let decision = admitted_resume")]+(here/"snapshot.rs").read_text(encoding="utf-8")+code[code.index("        let early: u16"):]
code += (o.src/"admission_stake.rs").read_text(encoding="utf-8")
assert mem.bytes_at(0x2c598df,1) == b"\x72"
expected = check(list(fixtures()), code, stake, {0x2c598df:0x76})
