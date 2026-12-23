"""Bounded negative rebuilding controls for the extra alloc partial."""
from pathlib import Path
import argparse
import itertools
import json
import subprocess
from families import HERE,SHA,Node,digest,compare,MD
from edges import objects

PROBE=Path("research/work-items/RE-001-i3929-wrapped-span-order/probe.rs")
A=0x230c870

def controls(root):
    s=PROBE.read_text()
    rows=[]
    for i,perm in enumerate(itertools.permutations(range(3))):
        q=s
        for triple in [("a","b","c"),("a","cap","n.wrapping_sub(cut)"),("a","a.wrapping_add(n)","0")]:
            old="("+", ".join(triple)+")"
            assert q.count(old)==1
            q=q.replace(old,"("+", ".join(triple[j] for j in perm)+")")
        rows.append((f"span-{i}",q))
    q=s[:s.index("if n > cut {")]+"if n <= cut { (a, a.wrapping_add(n), 0) } else { (a, cap, n.wrapping_sub(cut)) }"+s[s.index("\n            };\n            let p ="):]
    rows.append(("spanx-0",q))
    result=[]
    for name,source in rows:
        path=root/name
        path.mkdir(parents=True,exist_ok=True)
        (path/"probe.rs").write_text(source)
        subprocess.run(["rustc","+1.95.0","--target=x86_64-unknown-linux-gnu","--edition=2021",
                        "-Copt-level=3","-Coverflow-checks=yes","-Csymbol-mangling-version=v0",
                        "-Clto=thin","-Ccodegen-units=16","-Cllvm-args=-inline-threshold=450",
                        "-Cllvm-args=-rotation-max-header-size=2","-Clinker=true","--emit=obj","probe.rs"],
                       cwd=path,check=True)
        (code,rel),=[entry for sym,v in objects(path.glob("probe.probe.*.rcgu.o")).items()
                      if "5Owner" in sym and "drop_in_place" in sym for entry in v]
        result.append(dict(variant=name,source_sha256=digest(source.encode()),object=code.hex(),relocations=rel))
    return result

def run(results):
    node=Node()
    raw=node.body(A)
    assert len(raw)==227
    for i,row in enumerate(results):
        code=bytes.fromhex(row["object"])
        rel=row["relocations"]
        stats=compare(code,raw,rel)
        assert stats["non_relocation_difference_offsets"]==([77,78,79] if i<6 else [81,83])
        def clear(buf):
            ops=list(MD.disasm(buf[77:84],A+77))
            assert len(ops)==3 and all(op.mnemonic=="xor" and op.operands[0].reg==op.operands[1].reg for op in ops)
            return [op.reg_name(op.operands[0].reg) for op in ops]
        assert clear(raw)==["r14d","esi","eax"]
        assert clear(code)==(["esi","r14d","eax"] if i<6 else ["r14d","eax","esi"])
        row.update(comparison=stats,clear=clear(code),body_sha256=digest(code))
        print(row["variant"],hex(A),stats["raw_equal_bytes"],stats["equal_non_relocation_bytes"],
              stats["non_relocation_bytes"],clear(code),stats["non_relocation_difference_offsets"])
    assert len(results)==7
    return dict(target_sha256=SHA,frame=node.frames[A],target_body_sha256=digest(raw),results=results)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--build",type=Path)
    p.add_argument("--write",action="store_true")
    args=p.parse_args()
    assert __debug__ and (args.build or not args.write)
    out=HERE/"span.json"
    rows=controls(args.build) if args.build else json.loads(out.read_bytes())["results"]
    data=(json.dumps(run(rows),sort_keys=True,separators=(",",":"))+"\n").encode()
    if args.write:
        out.write_bytes(data)
    else:
        assert data==out.read_bytes()
