"""Verify Storage's local visibility path in Linux x86-64 #115. No target execution."""
from argparse import ArgumentParser
from pathlib import Path
import json
import subprocess
import sys

from image import HERE, PRIOR, digest, encode, inspect, require, tr
from tables import replay

BASE = "e5492762d03394abe0da53b41bcb0d5a1c51d4f6"
INPUTS = "98154dc6405ed7e59073f53877c5c2c38a5daf94e516bd996aa3c19d49647f68"
HARNESS = "1ee950529b46ffaaf0e020ff64fb920725d8df0fcb10a7856b3b0d7d1c443021"
OUTPUTS = "b187d5d34133a29415d43d4fdd130e5e532d8310e354defe39cb737395191e85"
ROCKS = Path("src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb")


def pins(filename,sha,base):
    raw = (HERE/filename).read_bytes()
    require(digest(raw) == sha, "pin map "+filename)
    result = {}
    for line in raw.decode().splitlines():
        value,name = line.split("  ")
        require(name not in result and digest((base/name).read_bytes()) == value, "hash "+name)
        result[name] = value
    return result


def logs(native):
    sources = pins("inputs.sha256",INPUTS,Path("."))
    harness = pins("harness.sha256",HARNESS,HERE)
    outputs = pins("repeat.log",OUTPUTS,HERE)
    require((len(sources),len(harness),len(outputs)) == (54,8,15),"hash lists")
    libs = (PRIOR/"logs/native.log").read_text().splitlines()
    alternate = {x+"/": subprocess.check_output([sys.executable,"-B",str(HERE/"variants.py"),x])
                 for x in ("ties","limits")}
    for filename,folder in [("native.log",""),("ties.log","ties/"),("limits.log","limits/"),("compiler.log",None)]:
        lines = (HERE/filename).read_text().splitlines()
        require(lines[0] == "g++ (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0","compiler")
        if native:
            require((native/filename).read_bytes() == (HERE/filename).read_bytes(),
                    "new build log "+filename)
        if folder is not None:
            obs = (HERE/folder/"observations.log").read_text().splitlines()
            require(lines[-len(obs):] == obs, "native summary")
            lines = lines[:-len(obs)]
        archives,units = [],[]
        for line in lines[1:]:
            h,k = line.split("  ")
            if k.endswith(".a"):
                require(line in libs,"native archive "+k)
                archives.append(k)
            elif k.endswith(".o"):
                require(len(bytes.fromhex(h)) == 32,"object digest")
                units.append(k)
            elif k in harness:
                expected = digest(alternate[folder]) if folder and k == "reference.cc" else harness[k]
                require(h == expected,"harness "+k)
            elif folder == "limits/" and k in ("fixtures.txt","rows.txt"):
                rows = (HERE/k).read_bytes().splitlines(keepends=True)
                require(h == digest(b"".join(l for l in rows if b" split5 " in l)), "same table "+k)
            elif (folder or "")+k in outputs:
                require(h == outputs[(folder or "")+k],"output "+k)
            else:
                path = ROCKS/k.removeprefix("rocksdb/")
                require(sources[str(path)] == h,"source "+k)
        require((len(archives),len(units)) == ((0,8) if folder is None else (6,0)),"build inputs")
    if native:
        for name in outputs:
            require((native/name).read_bytes() == (HERE/name).read_bytes(),"fresh output "+name)
    return outputs


def main():
    cli = ArgumentParser(allow_abbrev=False, description=__doc__)
    cli.add_argument("--record",action="store_true",help="write this packet's records.json")
    cli.add_argument("--native",type=Path,help="fresh output directory from rebuild.sh")
    options = cli.parse_args()
    outputs = logs(options.native)
    print("PASS 54 source and prior hashes, 8 harness hashes, 15 repeat outputs")
    if options.native:
        print("PASS all 15 Linux rebuild outputs byte-for-byte")
    prior = tr.inspect()
    require(json.loads(encode(prior)) == json.loads((PRIOR/"records.json").read_bytes())["static"],
            "Storage pin, table metadata and block reader")
    print("PASS prior blocks41, zstd43 and dicttable44 static replay")
    current = inspect()
    print("PASS Linux x86-64 #115",current["target"])
    print("PASS",len(current["bodies"]),"complete FDEs",sum(v["size"] for v in current["bodies"].values()),
          "bytes",len(current["direct"]),"direct transfers",len(current["relative"]),"relative slots",
          len(current["refs"]),"data references",len(current["excerpts"]),"instructions")
    f = current["fresh"]
    print("PASS",f["sections"],"fresh sections",f["bytes"],"bytes",f["relocations"],"input relocations",
          sum(f["modes"].values()),"placed fields",f["mutations"],"one-bit mutations rejected")
    print("PASS state dispatch, range metadata, descending sequence sort and type masks",current["masks"])
    primary = replay()
    order = replay(HERE/"ties",ties=True)
    for name,result in [("ordinary",primary),("ordering",order)]:
        tables = result["tables"]
        print("PASS",name,len(tables),"tables",sum(v["size"] for v in tables.values()),"bytes",
              sum(len(v["extents"]) for v in tables.values()),"blocks")
        print("PASS native lookup comparisons",dict(sorted(result["totals"].items())))
        print("PASS negative cases",dict(sorted(result["negative_cases"].items())))
    split = replay(HERE/"limits",limits=True)
    print("PASS split limits",split["totals"]["queries"],"same points and reads",
          split["negative_cases"]["cover_change"],"cover changes",
          split["negative_cases"]["hit_to_deleted"],"hits became deletions")
    print("PASS",3*sum(t["totals"]["queries"] for t in [primary,order,split]),
          "successful reader and table-cache Gets across 3 modes")
    data = encode(dict(base=BASE,inputs=INPUTS,harness=HARNESS,outputs=outputs,target=current["target"],
                       static=current,ordinary=primary,ordering=order,split_limits=split))
    path = HERE/"records.json"
    if options.record:
        path.write_bytes(data)
    require(path.read_bytes() == data,"record drift")
    print("PASS records.json",digest(data))


if __name__ == "__main__":
    main()
