"""RE-001 #3929. Vec::IntoIter::try_fold for perp asset selection."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = HERE.parent / "RE-010-node115-asset-key-try-fold" / "verify.py"
spec = importlib.util.spec_from_file_location("asset_key",prior)
asset = importlib.util.module_from_spec(spec)
spec.loader.exec_module(asset)
u,d,require = asset.u,asset.d,asset.require
digest = d.digest
WINDOW_PREFIX = "node115-perp-asset-fold-"
SHARD = "research/byte-windows/dep-rust-alloc-02.json"
START = 0x2706300
CASES = {START: ("probe",498)}
PLAN = asset.fold(0x277e390)


def extract(folder):
    rows = []
    for path in sorted(folder.glob("probe.*.rcgu.o")):
        blob = path.read_bytes()
        if blob[:4] != b"\x7fELF":
            continue
        for row in asset.functions(d.Object(blob),"probe.rs"):
            if "vec..into_iter..IntoIter" in row["symbol"] and len(row["body"]) == 996:
                rows.append(row)
    row, = rows
    return row


def check(folder):
    row = extract(folder/"first")
    require(row == extract(folder/"second"), "repeat")
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    native = frames.get(START)
    size = native["size"]
    require(size == 498 and native["lsda"] == 0x230f70, "FDE")
    target = frames.read(START,size)
    source = bytes.fromhex(row["body"])
    fields = row["relocations"]
    metrics = d.compare(source,target,fields)
    require(metrics["relocation_qualified"] and len(fields) == 3, "full body")
    names,stubs = asset.imports(frames.image)
    require(stubs["_Unwind_Resume"] == 0x63f0a50, "resume")
    require(asset.place(frames,names,stubs,START,PLAN,row) == target,"three destinations")
    padding = u.compare(native,frames.read,bytes.fromhex(row["cie"]),
                        bytes.fromhex(row["cfi"]),bytes.fromhex(row["lsda"]))
    caller = 0x22b9fe0
    code = frames.read(caller,frames.get(caller)["size"])
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86 import X86_OP_IMM
    md = Cs(CS_ARCH_X86,CS_MODE_64)
    md.detail = True
    calls = [i.address for i in md.disasm(code,caller) if i.mnemonic == "call" and
             i.operands[0].type == X86_OP_IMM and i.operands[0].imm == START]
    require(calls == [0x22ba043,0x22ba114],"first and subsequent item")
    for i in range(len(fields)):
        require(not d.compare(source,target,fields[:i]+fields[i+1:])["relocation_qualified"],
                "missing field")
    def accepts(candidate):
        if len(candidate) != size:
            return False
        try:
            placed = asset.place(frames,names,stubs,START,PLAN,dict(row,body=candidate.hex()))
        except ValueError:
            return False
        return placed == target

    require(accepts(source), "control")
    for i in range(size):
        changed = bytearray(source)
        changed[i] ^= 1
        require(not accepts(changed), "undetected change")
    for changed in (source[:-1],source+b"\0"):
        require(not accepts(changed), "boundary")
    record = dict(start=START,end=START+size,target_hash=digest(target),
                  source_body_sha256=digest(source),source_offset=0,comparison=metrics,
                  relocations=fields,destinations=[0x64e5b38,0x277e390,0x63f0a50],
                  resolver=0x46aac00,caller=caller,calls=calls,fde=native["fde"],
                  lsda=native["lsda"],trailing_nops=padding)
    return source,dict(target_sha256=d.SHA,object=row,records=[record])


def build_delta(records, bodies_sha, census_sha):
    prefix = str(HERE.relative_to(ROOT))
    binary, doc = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    require([r["start"] for r in records] == list(CASES), "selection")
    for j,r in enumerate(records):
        a = r["start"]
        size = CASES[a][1]
        require(r["end"] == a+size and r["comparison"]["relocation_qualified"], "coverage")
        windows.append(dict(
            id=WINDOW_PREFIX+f"{a:x}", target="node115", component="exchange", dependency="rust-alloc",
            label=f"Vec<u32>::IntoIter::try_fold, perpetual asset group check ({a:#x})",
            start=a, end=a+size, target_body_sha256=r["target_hash"], evidence=doc,
            source_kind="Rust 1.95.0 ThinLTO, layout representatives",
            boundary_basis="Complete caller-referenced FDE, object function, CFI, LSDA and text relocations",
            source=dict(path=binary, encoding="binary", offset=r["source_offset"], length=size,
                        body_sha256=r["source_body_sha256"]),
            relocations=dict(path=doc, pointer=["records",j,"relocations"])))
    return dict(windows=windows, evidence_sha256={binary:bodies_sha,doc:census_sha})


def register_shard():
    sys.path.insert(0,str(ROOT/"tools"))
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    old = json.loads(index.read_text(encoding="utf-8"))
    require(SHARD in old["shards"], "owner shard")
    register(HERE)
    registry = json.loads(index.read_text(encoding="utf-8"))
    rows = registry["windows"][len(old["windows"]):]
    require([w["start"] for w in rows] == list(CASES), "registered addresses")
    registry["windows"] = old["windows"]
    shard = ROOT/SHARD
    doc = json.loads(shard.read_text(encoding="utf-8"))
    doc["windows"].extend(rows)
    shard.write_text(json.dumps(doc,separators=(",",":"))+"\n", encoding="utf-8")
    index.write_text(json.dumps(registry,separators=(",",":"),ensure_ascii=False)+"\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--register",action="store_true")
    args = parser.parse_args()
    body,doc = check(args.build)
    for name,blob in [("bodies.bin",body),("census.json",(json.dumps(doc,indent=2)+"\n").encode())]:
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, "replay")
    print("node115",d.SHA,"two builds",digest(body))
    record, = doc["records"]
    print(hex(START),record["comparison"]["raw_equal_bytes"],"raw, 486 outside, 500 mutations rejected")
    for f,dst in zip(record["relocations"],record["destinations"],strict=True):
        print(hex(f["offset"]),f["kind"],f["symbol"],hex(dst))
    if args.register:
        register_shard()


if __name__ == "__main__":
    main()
