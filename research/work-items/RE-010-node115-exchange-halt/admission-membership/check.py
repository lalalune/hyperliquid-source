from pathlib import Path
import runpy
import subprocess

here = Path(__file__).resolve().parent
g = runpy.run_path(str(here.parent/"admission-gate/check.py"))
ctx, o, src, b, root = (g[k] for k in ("ctx", "o", "src", "b", "root"))
d = ctx["d"]
permission = o.base/"subdeployers.rs"
fragment = o.src/"admission_permission.rs"
print("module", o.sha(permission.read_bytes()), "fragment", o.sha(fragment.read_bytes()))
(root/"permissions.rs").write_bytes(permission.read_bytes())
fixture = runpy.run_path(str(here/"fixture.py"))["fixture"]
visited = set()
cases = [case[:2]+bytes([owner])+case[3:109]+bytes([pos, layout, mode])
         for case in (g["cases"][3], g["cases"][13*8+3])
         for owner in range(27) for pos in (0, 15, 19, 20)
         for layout in range(2) for mode in range(4)]
assert all(c[7:10] == b"a:X" and c[0] == 0 for c in cases)
for va in (0x469e170, 0x35bf6c0, 0x4552d70):
    raw, ins = o.body(va)
    print(hex(va), raw.hex())
slot, = [l for l in o.run("readelf", "-rW", o.elf).splitlines() if l.startswith("00000000064dfb50 ")]
assert "GLOB_DAT" in slot and "memcmp@" in slot
print(slot)


def run(patches=None):
    return g["replay"](ctx, cases, patches,
                       lambda *args: fixture(d, visited, *args))


expected = run()
for pc in (0x35bf6c0, 0x4552d70, 0x469e170, 0x469e271, 0x469e2b0, 0x469e2c1):
    assert pc in visited
print("visited", *(hex(pc) for pc in sorted(visited) if any(
    va <= pc < d.fdes[va] for va in (0x35bf6c0, 0x4552d70, 0x469e170))))
for layout in range(2):
    for mode in range(4):
        hits = [i for i,c in enumerate(cases) if c[110:] == bytes([layout, mode])
                and expected[i*24:i*24+4] == bytes.fromhex("a201010c")]
        print("delegated", layout, mode, len(hits))
        assert len(hits) == (26 if mode == 2 else 0)
code = g["code"].replace("chunks_exact(111)", "chunks_exact(112)")
code = code.replace("        let decision =", (here/"grants.rs").read_text(encoding="utf-8")+"        let decision =")
code = code.replace("            owner\n", "            schema.deployer\n")
code = code.replace("case[110] != 0", "schema.permits_halt(who, selector)")
code += "\nmod permissions;\n"+fragment.read_text(encoding="utf-8")
exe = root/"membership"
inputs = b"".join(cases)
print("cases", len(cases), o.sha(inputs), "target", o.sha(expected))
for wrong in (False, True):
    trial = code.replace("Hip3DeployActionVariant::HaltTrading", "Hip3DeployActionVariant::SetFeeRecipient") if wrong else code
    src.write_text(trial, encoding="utf-8")
    o.run(*b["args"], "-o", exe)
    got = subprocess.run([exe], input=inputs, capture_output=True, check=True).stdout
    assert len(got) == len(expected)
    count = sum(got[i:i+24] != expected[i:i+24] for i in range(0, len(got), 24))
    print("rust", o.sha(src.read_bytes()), o.sha(got), "different", count)
    assert bool(count) == wrong
src.write_text(code, encoding="utf-8")
for at, old, new in [(0x2c48306, 12, 11), (0x469e26a, 20, 19), (0x469e2c2, 1, 0)]:
    assert d.machine().read_code(at, 1)[0] == old
    changed = run({at: new})
    count = sum(changed[i:i+24] != expected[i:i+24] for i in range(0, len(expected), 24))
    print("mutation", hex(at), count)
    assert count
