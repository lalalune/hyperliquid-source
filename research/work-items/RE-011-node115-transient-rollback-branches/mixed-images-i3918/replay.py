"""From repository root, with locked dependencies in the offline cache."""
from pathlib import Path
import contextlib
import io
import runpy
import tempfile

here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()) as log:
    base = runpy.run_path(str(here.parent/"slot-handoff-i3918/replay.py"))
assert log.getvalue() == (here.parent/"slot-handoff-i3918/offline.log").read_text(encoding="utf-8")
print("slot handoff including seeded entry identical")
prior = base["prior"]
run, node, digest = base["run"], base["node"], base["digest"]
print("node115", digest(base["image"]))
for tool in ("rustc","cargo","python3","objdump","readelf"):
    print(run(tool,"--version").splitlines()[0])
for a,b in [(0x5be16e0,0x5be1b1b),(0x5be3400,0x5be3b49)]:
    line, = [x for x in prior["frames"] if f"pc={a:016x}..{b:016x}" in x]
    print(line,digest(base["read"](a,b-a)))
for a,b in [(0x5be19f2,0x5be1a1b),(0x5be39f6,0x5be3a31)]:
    print(base["clean"](run("objdump","-d","-Mintel","--insn-width=16",
          f"--start-address={hex(a)}",f"--stop-address={hex(b)}",node)),end="")
for site,dest in [(0x5be37c8,0x5be1e70),(0x5be3a0c,0x5be3340),(0x5be3a2c,0x5be1fd0)]:
    data=base["read"](site,5)
    assert data[0]==232 and site+5+int.from_bytes(data[1:],"little",signed=True)==dest
    print(hex(site),data.hex(),hex(dest))
for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        prior["build"](Path(tmp),here/"differential.rs",[
            ("next.rows[pos] = *row;", "next.rows[pos] = *row; next.rows[pos][56] ^= 1;"),
            ("self.outer.erase_at(i, state.seeds, record, slots);","let _ = slots;"),
            ("if slots.control != sentinel {","if slots.control != sentinel && result.is_ok() {"),
            ("next.rows[pos] = *row;", "next.rows[pos] = *row; next.rows[pos][24] ^= 1;")])
