"""Inspect complete negative 20/88 bulk loader candidates and the nested drain."""
import argparse
import json
from pathlib import Path

from edges import objects
from families import HERE, SHA, Node, digest, compare

def extract(path,needle):
    choices=[(name,body,rel) for name,rows in objects(path.glob("probe.probe.*.rcgu.o")).items()
             if needle in name for body,rel in rows]
    assert len(choices)==1,(needle,[k for k,_,_ in choices])
    name,body,rel=choices[0]
    return dict(symbol=name,length=len(body),object=body.hex(),sha256=digest(body),relocations=rel)

def run(outputs):
    node=Node()
    raw=node.body(0x1d07d00)
    assert len(raw)==3278
    evidence={}
    for offset,signature in (
        (0x16f,"498d4e70"),(0x344,"e877a27600"),(0x363,"48c1e603"),
        (0x47d,"4869f0e0000000"),(0x4af,"41837c240802"),(0x4bd,"4b8b742638"),
        (0x4cc,"48c1e603"),(0x4d8,"4b8b742660"),(0x4ec,"48c1e605"),
        (0x515,"e8c6347400"),(0x53b,"48698c2480000000d8000000")):
        assert raw[offset:offset+len(signature)//2].hex()==signature
        evidence[hex(0x1d07d00+offset)]=signature
    for mode,d in outputs.items():
        b=bytes.fromhex(d["object"])
        assert len(b)==d["length"] and digest(b)==d["sha256"]
        if mode=="nested_drain":
            result=compare(b,node.body(0x244b6e0),d["relocations"])
            print("Nested drain",hex(0x244b6e0),result["raw_equal_bytes"],result["equal_non_relocation_bytes"],result["non_relocation_bytes"])
        else:
            assert len(b)!=len(raw)
            print("Nested bulk",mode,len(b),"vs",len(raw),"extent mismatch")
    return dict(target_sha256=SHA,frame=node.frames[0x1d07d00],target_body_sha256=digest(raw),anchors=evidence,
                objects=outputs,nested_drain_comparison=result)

if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--build",type=Path)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    assert __debug__ and (args.build or not args.write)
    out=HERE/"nested.json"
    if args.build:
        sources={m:extract(args.build/f"bulk-{m}","9bulk_push") for m in ["4,120","3,100","3,120"]}
        key="4ItemE10dying_next"
        sources["nested_drain"]=extract(args.build/"bulk-4,120",key)
    else:
        sources=json.loads(out.read_bytes())["objects"]
    report=(json.dumps(run(sources),sort_keys=True,separators=(",",":"))+"\n").encode()
    if args.write:
        out.write_bytes(report)
    else:
        assert out.read_bytes()==report
