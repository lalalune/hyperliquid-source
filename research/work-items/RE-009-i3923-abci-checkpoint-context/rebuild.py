"""Offline #115 checkpoint context probe. The linked driver is never run."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

base = Path("research/work-items/RE-008-node115-abci-context-rmp/harness")
root = Path(sys.argv[1])
probe = root/"probe"
if not probe.exists():
    shutil.copytree(base,probe,ignore=shutil.ignore_patterns("target"))
if sys.argv[2:]==["--fetch"]:
    subprocess.run(["cargo","+1.95.0","fetch","--locked"],cwd=probe,check=True)
    sys.exit()

lib = Path("ctx/src/lib.rs")
app = Path("app/src/main.rs")
source = (base/lib).read_text(encoding="utf-8").replace("pub round: u64","pub round: Round")
source = source.replace("pub tx_index: Option<u64>", "pub tx_index: Option<usize>")
source = source.replace("pub struct HardforkHolder {\n    pub hardfork: Hardfork,",
                        "pub struct HardforkHolder {\n    pub other: u64,")
source = source.replace("time: NaiveDateTime,", "time: Time,")
source += "\n#[derive(Serialize)] pub struct Time(pub NaiveDateTime);\n"
driver = (base/app).read_text(encoding="utf-8").replace("version: 2, round: 3","version: 2, round: Round(3)")
driver = driver.replace("hardfork: Hardfork { version: 1, round: 2 },","other: 12,")
driver = driver.replace("time: t,", "time: Time(t),")
source = source.replace("pub mac: u64","pub mac: Mac")
source += "\n#[derive(Serialize)] pub struct Mac(pub u64);\n"
driver = driver.replace("mac: 11","mac: Mac(11)")
for value,field in enumerate("abcde",4):
    source = source.replace(f"pub {field}: u64,",f"pub {field}: Mac,")
    driver = driver.replace(f" {field}: {value},",f" {field}: Mac({value}),")
for mode in ("swap","key","base"):
    s,a = source,driver
    if mode=="swap":
        s = s.replace("pub version: u64,\n    pub round: Round,",
                      "pub version: Round,\n    pub round: u64,")
        a = a.replace("version: 2, round: Round(3)", "version: Round(2), round: 3")
    if mode=="key":
        s,a = (v.replace("next_lid","next_dil") for v in (s,a))
    (probe/lib).write_text(s, encoding="utf-8")
    (probe/app).write_text(a, encoding="utf-8")
    subprocess.run(["cargo","+1.95.0","build","--locked","--offline","--release","-j4"],
                   cwd=probe,env=dict(os.environ,RUSTFLAGS="-Csave-temps"),check=True)
    dest = root/mode
    dest.mkdir(exist_ok=True)
    shutil.copyfile(probe/lib,dest/"lib.rs")
    shutil.copyfile(probe/app,dest/"main.rs")
    for obj in (probe/"target/release/deps").glob("*.rcgu.o"):
        shutil.copyfile(obj,dest/obj.name)
