"""Look for a distinguishing direct or RIP-relative use of either sequence visitor."""
import json
from predict import (PC, HERE, TARGET, DIGEST, sha, View, check, one, compiler_sections,
                     external, operand, relocation_skeleton)


def show():
    check(sha(TARGET.read_bytes())==DIGEST,"image")
    roots,_=compiler_sections()
    v=View(0x33,roots)
    report=json.loads((HERE/"prediction.json").read_bytes())["witnesses"]["visitor"]
    twins=report["candidates"]["452"]
    check(twins==report["candidates"]["1762"] and len(set(twins))==2,"pair")
    for p,refs in v.rip_users(twins).items():
        check(not refs and p not in v.dyn.values(),"unexpected witness")
        print(f"{p:#x} zero decoded exterior RIP users and zero RELATIVE pointers")
    pairs=set()
    for n,drop,first,second in ((1975,1580,386,1528),(2038,1631,407,1577),(2236,1662,452,1762)):
        for pc in v.by_size[n]:
            d=operand(v,pc,drop)
            if d not in {operand(v,peer,1662) for peer in report["exterior"]} | {
                operand(v,report["anchors"][1],1804)}:
                continue
            x,y=operand(v,pc,first),operand(v,pc,second)
            if not (v.sizes.get(x)==v.sizes.get(y) and v.sizes.get(x) in (105,116)):
                continue
            a,b=external(v,x),external(v,y)
            check(x!=y and a==b and relocation_skeleton(v,x,list(a))==relocation_skeleton(v,y,list(b)),
                  "not two same-shape visits")
            print(f"{n} bytes, decoder {pc:#x}, cleanup {d:#x}, "
                  f"first {x:#x}, second {y:#x}, first higher {x>y}")
            pairs.add((n,d,x>y))
    check(len(pairs)==8 and {o for n,d,o in pairs if n==2236}=={True}
          and all({o for n,d,o in pairs if n==k}=={False,True} for k in (1975,2038)),
          "cohort census")
    print(f"{PC['any']:#x} held out. The narrower sibling groups exhibit both orders.")


if __name__=="__main__":
    show()
