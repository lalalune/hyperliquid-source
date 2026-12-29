"""Static #115 calls and controlled Rust differential. Run from repo root."""
from pathlib import Path
import runpy
import subprocess as sp
import tempfile

here = Path(__file__).resolve().parent
r = runpy.run_path(str(here.parent/"inner-remove-i3918/replay.py"))
run, node, src = r["run"], r["B"], r["S"]
entry = r["target"](0x5be1e70,0x5be1fc5,[(0x5be37c8,0x5be1e70),
    (0x5be195a,0x5be2e00),(0x5be1b5f,0x5be2e00)])
frames = run("readelf","-wf",node).splitlines()
for a,b in [(0x5be16e0,0x5be1b1b),(0x5be1b20,0x5be1b9c),(0x5be2e00,0x5be2eab)]:
    line, = [x for x in frames if f"pc={a:016x}..{b:016x}" in x]
    print(line)
    print(run("objdump","-d","-Mintel",f"--start-address={hex(max(a,0x5be1922))}",
              f"--stop-address={hex(0x5be1995 if a==0x5be16e0 else b)}",node))
rels = run("readelf","-rW",node).splitlines()
for off,got,dest in [(0x14,0x64dfa78,"64ffe90"),(0x149,0x64e6d78,"5be16e0")]:
    assert 0x5be1e70+off+4+int.from_bytes(entry[off:off+4],"little",signed=True)==got
    line, = [x for x in rels if x.startswith(f"{got:016x} ")]
    assert "RELATIVE" in line and line.endswith(dest)
    print(line)

def build(d, harness, mutations):
    run("cargo","build","--offline","--locked","--release","--manifest-path",src/"Cargo.toml",
        "--target-dir",d)
    args=["rustc","--edition=2024","-O","-L",f"dependency={d}/release/deps"]
    for name,crate in [("physical","node115_transient_rollback_physical"),
                       ("foldhash","foldhash"),("hashbrown","hashbrown")]:
        lib, = (d/"release/deps").glob(f"lib{crate}-*.rlib")
        args+=["--extern",f"{name}={lib}"]
    for old,new in [("",""),*mutations]:
        for f in src.parent.glob("*.rs"):
            data=f.read_text(encoding="utf-8")
            if old and f.name=="reserve.rs":
                assert data.count(old)==1
                data=data.replace(old,new)
            (d/f.name).write_text(data, encoding="utf-8")
        lib=d/"libmodel.rlib"
        run("rustc","--edition=2024","-O","--crate-type=lib","--crate-name=model",d/"lib.rs","-o",lib)
        run(*args,"--extern",f"model={lib}",harness,"-o",d/"trial")
        result=sp.run([d/"trial"],capture_output=True,text=True,timeout=15)
        if old:
            assert result.returncode==101 and "assertion" in result.stderr, result.stderr
            print("rejected",old,"=>",new)
        else:
            assert result.returncode==0,result.stderr
            print(result.stdout.strip())

for i in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        build(Path(tmp),here/"differential.rs",[
            ("state ^ u64::from(tail)","state.wrapping_add(u64::from(tail))"),
            ("row[..20].try_into()", "row[1..21].try_into()"),
            ("group.contains(&255)","group.iter().any(|&x| x >= 128)")])
