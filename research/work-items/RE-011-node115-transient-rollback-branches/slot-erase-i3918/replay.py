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
for start,end in [(0x5be1140,0x5be129c),(0x5be3340,0x5be33fd)]:
    line, = [s for s in prior["frames"] if f"pc={start:016x}..{end:016x}" in s]
    print(line,digest(base["read"](start,end-start)))
    print(base["clean"](run("objdump","-d","-Mintel","--insn-width=16",
          f"--start-address={hex(start)}",f"--stop-address={hex(end)}",node)),end="")
for site,size,dest in [(0x5be3a0c,5,0x5be3340),(0x5be3355,5,0x5be2460),
                       (0x5be3389,5,0x5be2d40),(0x5be33ca,5,0x5be1140)]:
    data = base["read"](site,size)
    assert site+size+int.from_bytes(data[-4:],"little",signed=True)==dest
    print(hex(site),data.hex(),hex(dest))
assert base["vectors"].splitlines()[0].endswith("b57bd9a0174780be")
for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        prior["build"](Path(tmp),here/"differential.rs",[
            ("Some(slots.rows[index][32..]", "Some(slots.rows[index][..32]"),
            ("slots.guard.items = items as usize","slots.guard.items = items as usize + 1"),
            ("slots.guard.growth_left = growth as usize","slots.guard.growth_left = 0"),
            ("slot_hash(&record.key, seed, seeds.shared)", "slot_hash(&record.key, seed, 0)")])
