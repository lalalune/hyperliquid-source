"""Print independent code substitutions and data additions. No registry writes."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
HOME = Path("research/work-items/RE-009-i3910-numeric37")
OWNERS = {0x15623e0: None, 0x2a02000:"vendored-crates", 0x153dd10:"vendored-crates",
          0x1538460:"rust-core", 0x1501360:None}


def sha(buf):
    return sha256(buf).hexdigest()


def source(name, offset, length):
    b = (HERE/name).read_bytes()[offset:offset+length]
    if len(b) != length:
        raise ValueError("short evidence")
    return dict(path=str(HOME/name),encoding="binary",offset=offset,length=length,body_sha256=sha(b))


def rows(part="all"):
    if part not in ("all","code","data"):
        raise ValueError("usage: proposal.py [code|data]")
    prior = json.loads((HERE/"previous.json").read_bytes())
    result = json.loads((HERE/"comparison.json").read_bytes())
    if result["target_sha256"] != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
        raise ValueError("wrong target")
    evidence = str(HOME/"comparison.json")
    code, data = [], []
    cursor = 0
    for i,(old,r) in enumerate(zip(prior,result["records"],strict=True)):
        pc = old["start"]
        n = old["end"]-pc
        src = source("placed.bin",cursor,n)
        if (old["component"],old["target"],old.get("dependency"),old["id"],pc,pc+n,
                old["target_body_sha256"],src["body_sha256"],cursor,n) != (
                "foundation","node115",OWNERS[pc],r["id"],r["start"],r["end"],
                r["target_body_sha256"],r["source_body_sha256"],r["source_offset"],r["source_length"]):
            raise ValueError("candidate identity")
        record = dict(old,prior_candidate=old,evidence=evidence,source=src,
            source_kind="Rust 1.95.0 post-ThinLTO function with independently predicted ELF references",
            boundary_basis=f"Linux #115 full FDE and STT_FUNC, {len(r['sites'])} exception rows, "
                           f"{r['placed_relocations']} fields placed and {r['surviving_relocations']} open.")
        if pc == 0x2a02000:
            record["label"] = "anyhow::Error::msg(String) for shared diagnostics (0x2a02000)"
        if pc == 0x1538460:
            if r["relocations"] != [dict(offset=580,kind=4,addend=-4)] or r["raw_equal"] != n-2:
                raise ValueError("unpredicted local wrapper")
            record["relocations"] = dict(path=evidence,pointer=["records",i,"relocations"])
        else:
            if src["body_sha256"] != old["target_body_sha256"] or r["relocations"] or r["raw_equal"] != n:
                raise ValueError("nonexact body")
            del record["relocations"]
        cursor += n
        code.append(record)
        if pc != 0x1501360:
            continue
        for key,section,title in (("index",".eh_frame_hdr","unwind index"),
                                  ("fde",".eh_frame","frame description entry"),
                                  ("lsda",".gcc_except_table","exception table without alignment")):
            desc = r["metadata"][key]
            address, size = desc["address"],desc["data_size"]
            src = source("generator-unwind.bin",desc["data_source_offset"],size)
            if src["body_sha256"] != sha(bytes.fromhex(desc["bytes_hex"])[:size]):
                raise ValueError("generator metadata")
            data.append(dict(id=f"node115-foundation-generated-name-{key}-{address:x}",component="foundation",
                target="node115",section=section,address=address,size=size,source=src,
                label=f"Timestamp and random word name {title} ({address:#x})",
                source_kind="Rust 1.95.0 unwind metadata and independently linked search row",
                boundary_basis="Full compiler section and flanking unwind records. The generator was hidden "
                               "with its FDE, search row and exception data throughout placement.",
                target_body_sha256=src["body_sha256"],evidence=evidence,relocations=None))
    if ([r["start"] for r in code] != list(OWNERS) or cursor != 2420 or
            [(r["address"],r["size"]) for r in data] != [(0xba2194,8),(0x104af3c,68),(0x175b88,37)]):
        raise ValueError("wrong scope")
    paths = ["comparison.json","controls.json","previous.json","objects.json","prediction.json"]
    if part != "data":
        paths += ["placed.bin","records.json"]
    if part != "code":
        paths.append("generator-unwind.bin")
    return dict(windows=code if part != "data" else [],data_windows=data if part != "code" else [],
                evidence_sha256={str(HOME/f):sha((HERE/f).read_bytes()) for f in paths})


if __name__ == "__main__":
    json.dump(rows(*sys.argv[1:]),sys.stdout,indent=2, sort_keys=True)
    print()
