"""Check the proposal with byte_progress and a provisional in-memory registry."""
from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import sys

from replay import HERE, digest, edges, live, require
from controls import reject


class Trial(edges.Registry):
    def __init__(self, base, staged):
        self.elf=base.elf
        self.code=dict(base.code)
        self.objects=dict(base.objects)
        self.pins=dict(base.pins)
        self.pins.update(staged["evidence_sha256"])
        for r in staged["windows"]:
            self.code[r["start"]]=r
        for r in staged["data_windows"]:
            self.objects[r["address"]]=r
        self.starts=sorted(self.objects)
        require(all(a+self.objects[a]["size"]<=b for a,b in zip(self.starts,self.starts[1:])),
                "overlapping data")

    def evidence(self, path):
        if Path(path).parent.name==HERE.name:
            raw=(HERE/Path(path).name).read_bytes()
            require(digest(raw)==self.pins[path],"changed packet file")
            return raw
        return super().evidence(path)


def main():
    scratch=Path(sys.argv[1])
    code,data=[json.loads((scratch/name).read_bytes()) for name in ("replacements.json","additions.json")]
    bound={**code,"schema_version":1,"data_windows":data["data_windows"]}
    for path,h in data["evidence_sha256"].items():
        require(bound["evidence_sha256"].setdefault(path,h)==h,"inconsistent evidence hashes")
    bound["targets"]=json.loads(Path("research/byte-windows.json").read_bytes())["targets"]
    require(len(bound["windows"])==6 and len(bound["data_windows"])==3,"proposal dimensions")
    with tempfile.TemporaryDirectory(dir=scratch) as t:
        root=Path(t)
        for name in ["provenance/artifacts.json",bound["targets"]["node115"]["path"]]:
            f=root/name
            f.parent.mkdir(parents=True,exist_ok=True)
            os.link(Path(name).resolve(),f)
        for name in bound["evidence_sha256"]:
            f=root/name
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes((HERE/f.name).read_bytes())
        (root/"trial.json").write_text(json.dumps(bound))
        result=edges.bp.load_coverage(root,"trial.json",[dict(id="foundation",artifact="node115")])
        for key,n in (("windows",1760),("data_windows",39)):
            records=result[key]
            require(sum(r["bytes"] for r in records)==n and
                    all(r["raw_equal"] and not r["relocation_bytes"] for r in records),"trial comparison")
            print("byte_progress",key,len(records),"rows",n,"raw bytes, 0 relocation bytes")
    base=edges.Registry(edges.Elf())
    live(Trial(base,bound),bound)
    trial=Trial(base,bound)
    row=bound["windows"][0]
    trial.code[row["start"]]=deepcopy(row)
    trial.code[row["start"]]["prior_candidate"]["label"]="wrong predecessor"
    reject(live,trial,bound)
    trial=Trial(base,bound)
    row=bound["data_windows"][1]
    trial.objects[row["address"]]=dict(row,size=row["size"]-1)
    reject(live,trial,bound)
    print("Changed predecessor and shortened data rejected")


if __name__=="__main__":
    main()
