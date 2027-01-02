# SPDX-License-Identifier: MIT
"""Rebuild the ranked filter's Rayon producer, bridge and batch completion."""
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).parent
m = runpy.run_path(str(here.parent / "ranked-insertion/replay.py"))
read, sha = m["read"], m["sha"]
source = m["model"].split("use std::collections::LinkedList")[0] + (here / "filter.rs").read_text()
command = "cargo +1.95.0 rustc --offline --locked --release -- -Csave-temps"
pattern = "13with_producer17|24bridge_producer_consumer6helper17|ListVecFolder.*8complete17|6Folder12consume_iter17"
def build(test):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp) / "run"
        root.mkdir()
        for src, dest in [("profile.toml", "Cargo.toml"), ("deps.lock", "Cargo.lock")]:
            (root / dest).write_bytes((here / src).read_bytes())
        (root / "row.rs").write_text(source)
        sp.run(command.split(), cwd=root, check=True)
        out = {}
        for obj in (root / "target/release/deps").glob("row.row*.o"):
            out.update(m["extract"](obj, pattern))
        if test:
            log = sp.check_output("cargo +1.95.0 test --lib --offline --locked".split(), cwd=root, text=True)
            if not ("2 passed" in log):
                raise AssertionError()
        return out

if __name__ == "__main__":
    built = build(True)
    if not (built == build(False)):
        raise AssertionError()
    print("RE-001 #3906 node #115", m["digest"])
    print("Two builds agree. Ordering and parallel split tests passed.")
    frames = sp.check_output(["readelf", "-wf", m["node"]], text=True).splitlines()
    dyn = sp.check_output(["readelf", "-rW", m["node"]], text=True).splitlines()
    bindings = []
    for slot, value in [(0x64e4e70,0x5bbc210),(0x64df4a0,0x635de30),(0x64df6b8,0x1680e80),
                        (0x648f4f8,0x446f0f),(0x64df480,0x6355830),(0x64df490,0x141e251),
                        (0x64df4c0,0x1680cab),(0x64df730,0x1680e60)]:
        line, = [s for s in dyn if s.startswith(f"{slot:016x} ")]
        if not ("RELATIVE" in line and int(line.split()[-1],16)==value):
            raise AssertionError()
        bindings.append(line)
    if not (read(0x7d3c9f,9,".rodata")==b"mid > len"):
        raise AssertionError()
    if not (read(0x446f0f,54,".rodata").endswith(b"/rayon/src/vec.rs")):
        raise AssertionError()
    if not (struct.unpack("<QQII",read(0x648f4f8,24,".data.rel.ro"))==(0,54,221,35)):
        raise AssertionError()
    if not (read(0x457c7b3,5)==b"\xe8"+struct.pack("<i",0x457d950-0x457c7b8)):
        raise AssertionError()
    specs = [
        ("13with_producer17",0x457d950,298,[0x5bbd780,0x64e4e70,0x3ebd810,0x64df4a0,
          0x7d3dc0,0x648f398,0x64df730,0x4534c70,0x64df4a0,0x63f0a50,0x64df4c0]),
        ("6helper17",0x3ebd810,554,[0x3913ec0,0x35c3940,0x5bbd780,0x64e4e70,0x3b92090,
          0x64df4a0,0x7d3c9f,0x648f4f8,0x64df6b8]),
        ("8complete17",0x35c3940,243,[0x64df480,0x64df4a0,0x64df490,0x64df4a0,
          0x4591b90,0x63f0a50,0x64df4c0])]
    records = []
    for part,a,n,edges in specs:
        name, = [k for k in built if part in k]
        b,r = built[name]
        t = read(a,n)
        frame, = [s for s in frames if " FDE " in s and f"pc={a:016x}..{a+n:016x}" in s]
        if not (len(b)==n==sum(i.size for i in m["decoder"].disasm(t,a))):
            raise AssertionError()
        stats = m["compare"](b,t,r)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        placed = bytearray(b)
        for x,addr in zip(r,edges,strict=True):
            j = x["offset"]
            if not (x["kind"] in (2,4,9) and x["addend"]==-4 and x["width"]==4):
                raise AssertionError()
            if not (placed[j:j+4]==bytes(4)):
                raise AssertionError()
            struct.pack_into("<i",placed,j,addr-a-j-4)
        if not (placed==t):
            raise AssertionError()
        for j in range(n):
            bad=placed.copy()
            bad[j]^=1
            if not (bad!=t):
                raise AssertionError()
        print(hex(a),stats["raw_equal_bytes"],"raw",len(r),"fields",n,"placed and corruptions rejected")
        records.append(dict(name=name,frame=frame,source=b.hex(),target=t.hex(),relocations=r,
                            destinations=list(map(hex,edges)),stats=stats))
    if not (records[0]["relocations"][2]["symbol"]==records[1]["name"]):
        raise AssertionError()
    bridge=records[1]["relocations"]
    if not (bridge[1]["symbol"]==records[2]["name"]):
        raise AssertionError()
    if not (bridge[0]["symbol"] in built and "consume_iter" in bridge[0]["symbol"]):
        raise AssertionError()
    if not ([x["kind"] for x in bridge]==[4,4,4,9,4,9,2,2,9]):
        raise AssertionError()
    if not ([x["offset"] for x in bridge]==[106,139,164,200,341,426,532,539,550]):
        raise AssertionError()
    if not (all(s in x["symbol"] for s,x in zip(["consume_iter","ListVecFolder","call_once",
               "global_registry","in_worker","sdallocx","anon","anon","panic_fmt"],bridge))):
        raise AssertionError()
    wrong=bytearray.fromhex(records[1]["target"])
    struct.pack_into("<i",wrong,106,0x35c3940-0x3ebd810-110)
    if not (wrong!=read(0x3ebd810,554)):
        raise AssertionError()
    print("Wrong completion destination rejected at consume call. Panic site rayon/src/vec.rs 221:35.")
    result=dict(target_sha256=m["digest"],command=command,source_sha256=sha(source.encode()),
                bindings=bindings,records=records)
    files={"records.json":json.dumps(result,indent=2)+"\n","bridge.hex":records[1]["source"]+"\n"}
    for f,data in files.items():
        if sys.argv[1:]==["--emit"]:
            (here/f).write_text(data)
        else:
            if not ((here/f).read_text()==data):
                raise AssertionError()
