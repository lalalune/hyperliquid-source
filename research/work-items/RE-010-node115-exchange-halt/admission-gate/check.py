from pathlib import Path
import runpy
import subprocess

here = Path(__file__).resolve().parent
a = runpy.run_path(str(here.parent/"admission-row/check.py"))
ctx, o, src, b, root = (a[k] for k in ("ctx", "o", "src", "b", "root"))
replay = runpy.run_path(str(here/"oracle.py"))["replay"]
cases = [c+bytes([20, 0]) for c in a["p"]["cases"]]
cases += [c+bytes([i, allow]) for c in a["p"]["cases"][:832]
          if c[7:10] == b"a:X" and c[6] == 3 and c[5] == 0
          for i in range(20) for allow in range(2)]
for table in (0x60a7a8, 0x60a800, 0x60a848):
    print("table[3]", hex(table), o.data[table+12:table+16].hex())
expected = replay(ctx, cases)
prefix = b["body"]+a["fragment"].read_text(encoding="utf-8")+(o.src/"admission_gate.rs").read_text(encoding="utf-8")
main = b["main"].split("        let mut called = false;")[0].replace("chunks_exact(109)", "chunks_exact(111)")
code = prefix+main+(here/"observe.rs").read_text(encoding="utf-8")+"    }\n}\n"+b["probe"]
exe = root/"gate"
src.write_text(code, encoding="utf-8")
print("source", o.sha(src.read_bytes()), "cases", len(cases), o.sha(b"".join(cases)))
o.run(*b["args"], "-o", exe)
got = subprocess.run([exe], input=b"".join(cases), capture_output=True, check=True).stdout
print("target", o.sha(expected), "rust", o.sha(got))
assert got == expected
for at, old, new in [(0x2c48306, 12, 13), (0x2c48366, 0x74, 0x75), (0x2c4874f, 0x7e, 0x6e)]:
    assert ctx["d"].machine().read_code(at, 1)[0] == old
    changed = replay(ctx, cases, {at: new})
    count = sum(expected[i:i+24] != changed[i:i+24] for i in range(0, len(expected), 24))
    print("target mutation", hex(at), count)
    assert count
