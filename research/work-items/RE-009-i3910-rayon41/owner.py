"""Check proposal provenance, owner and target. Optionally audit a specified git commit."""
import json
from pathlib import Path
import sys
import struct
from copy import deepcopy
from elftools.elf.elffile import ELFFile
from proposal import proposals,HOME,P,require,sha
from outside import DIGEST,TARGET
from controls import reject
from byte_progress import compare,compare_data


def audit(rows,rev):
    # Optional and read-only. The changing registries are not packet inputs.
    import scan
    scan.INTERVALS=[(r["start"],r["end"]) for r in rows["windows"]]
    scan.IDS={r["id"] for r in rows["windows"]}
    scan.DATA={r["address"]:(r["address"]+r["size"],"",r["section"]) for r in rows["data_windows"]}
    scan.DATA_IDS={r["id"]:r["address"] for r in rows["data_windows"]}
    a,b=scan.audit(rev)
    require(not a and not any(b.values()),"prior claim or ID collision")
    print("baseline",rev,"no prior claims or ID collisions")


def validate(out):
    require(out==proposals(),"modified proposed record")
    require(len({w["id"] for w in out["windows"]+out["data_windows"]})==12,"duplicated ID")


def check(out):
    validate(out)
    require(sha(TARGET.read_bytes())==DIGEST,"node #115")
    raw,masked,data=0,0,0
    src=lambda p:(P/Path(p).relative_to(HOME)).read_bytes()
    with TARGET.open("rb") as f:
        elf=ELFFile(f)
        slots={a:(info&0xffffffff,ad) for a,info,ad in
               struct.iter_unpack("<QQq",elf.get_section_by_name(".rela.dyn").data())}
        for r in out["windows"]+out["data_windows"]:
            path=r["source"]["path"]
            index=r["source"]["offset"]
            n=r["source"]["length"]
            b=src(path)[index:index+n]
            require(sha(b)==r["source"]["body_sha256"],"excerpt digest")
            sec=elf.get_section_by_name(r.get("section",".text"))
            p=r.get("start",r.get("address"))
            off=p-sec["sh_addr"]
            require(0<=off and off+n<=sec["sh_size"],"section extent")
            f.seek(off+sec["sh_offset"])
            actual=f.read(n)
            require(sha(actual)==r["target_body_sha256"],"reference digest")
            if "start" in r:
                rel=r.get("relocations")
                fields=[]
                if rel:
                    owner=json.loads(src(rel["path"]))
                    for k in rel["pointer"][:-1]:
                        owner=owner[k]
                    require((owner["start"],owner["end"],owner["source_offset"],owner["source_body_sha256"])==
                            (p,r["end"],index,sha(b)),"relocation owner")
                    fields=owner[rel["pointer"][-1]]
                report=compare(b,actual,fields)
                require(report["relocation_qualified"] and n==r["end"]-p,"text match")
                raw+=report["raw_equal_bytes"]
                masked+=report["relocation_bytes"]
            else:
                require(r["size"]==n and not any(p-i in slots for i in range(1,8)),"data overlap")
                require(compare_data(b,actual,[],slots,p)["raw_equal"],"data match")
                data+=n
    require((raw,masked,data)==(3175,8,390),"scope")
    print("verified",raw,"raw text, masks",masked,"data",data)
    bad=0
    for kind in ("windows","data_windows"):
        for j in range(len(out[kind])):
            for key,val in (("component","storage"),("dependency","rust-core"),("target","other"),
                            ("target_body_sha256","0"*64),("relocations",{}),
                            ("address" if kind=="data_windows" else "start",0)):
                trial=deepcopy(out)
                trial[kind][j][key]=val
                reject(lambda:validate(trial),"owner or source substitution")
                bad+=1
    print("rejected",bad,"owner, mask, digest and address mutations")


if __name__=="__main__":
    rows=proposals()
    check(rows)
    if len(sys.argv)>1:
        audit(rows,sys.argv[1])
