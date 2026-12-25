"""Static check for every Hyper Body caller used by the Axum placement packet."""
from pathlib import Path
import json
import runpy
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile
from io import BytesIO

HERE = Path(__file__).resolve().parent
p = SimpleNamespace(**runpy.run_path(str(HERE / "rebuild.py"))).p
image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
p.check(p.digest(image) == p.TARGET, "wrong target")
text = ELFFile(BytesIO(image)).get_section_by_name(".text")
bias = text["sh_addr"] - text["sh_offset"]

pool = (HERE.parent / "RE-002-node115-hashbrown-hyper-body-link/compiler-code.bin").read_bytes()
census = (HERE.parent / "RE-002-node115-hashbrown-hyper-upgrades/unplaced.json").read_bytes()
p.check(p.digest(census) == "bffc8f00df78c42a96ace227efb46e4cdc5f1f7f22b4397fb6dc1e435389935a", "body census")
source = json.loads(census)["records"][13]
pos = source["source_offset"]
section = pool[pos:pos+694]
p.check(p.digest(section) == source["source_body_sha256"], "compiler section")
records = json.loads((HERE / "records.json").read_bytes())
p.check(records["target_sha256"] == p.TARGET, "target mismatch")
seen = {int(row["body"], 16) for rows in records["witnesses"]["callers"].values() for row in rows}
for a in sorted(seen):
    actual = image[a-bias:a-bias+694]
    result = p.compare(section, actual, source["relocations"])
    p.check(result["relocation_qualified"], "body candidate " + hex(a))
    print(hex(a), "archived Body compiler match outside", len(source["relocations"]), "relocations")
