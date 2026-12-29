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
for start,end in [(0x5be1fd0,0x5be222b),(0x5be12a0,0x5be16db)]:
    line, = [s for s in prior["frames"] if f"pc={start:016x}..{end:016x}" in s]
    print(line,digest(base["read"](start,end-start)))
    print(base["clean"](run("objdump","-d","-Mintel","--insn-width=16",
          f"--start-address={hex(start)}",f"--stop-address={hex(end)}",node)),end="")
for site,size,dest in [(0x5be3a2c,5,0x5be1fd0),(0x5be2200,6,0x64ec280),
                       (0x5be1338,5,0x5be0cb0),(0x5be151a,5,0x5be2d40)]:
    data = base["read"](site,size)
    assert site+size+int.from_bytes(data[-4:],"little",signed=True)==dest
    print(hex(site),data.hex(),hex(dest))
rel, = [s for s in prior["rels"] if s.startswith("00000000064ec280 ")]
assert "RELATIVE" in rel and rel.endswith("5be12a0")
print(rel)
assert base["vectors"].splitlines()[0].endswith("b57bd9a0174780be")
for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        prior["build"](Path(tmp),here/"differential.rs",[
            ("shared ^ lane(24)","shared ^ lane(16)"),
            ("slots.guard.items += 1","slots.guard.items += 0"),
            ("value.copy_from_slice(self.value)","value.copy_from_slice(self.key)"),
            ("slots.rows[index][..32].copy_from_slice(self.key)","slots.rows[index][..32].copy_from_slice(self.value)")])
