"""RE-006 cloid tracker restore. Runs three sequences through node #115's
placement 0x58fc770 and cancellation 0x58e0280 with the whole-call replay
world, and prints each operation's reply, levels and client-ID tracker
entries (`client owner cloid oid`).

  python3 -B research/work-items/RE-006-node115-cloid-tracker-restore/probe.py [--check]
"""
import hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/"RE-006-node115-whole-match-call"))
import replay as r
import verify as v
from scenarios import p

CID="07070707070707070707070707070701"
CASES=[
    ("newest_cancelled","AB",[p("A",0,49000,500,2,0,CID),p("A",0,49001,500,2,0,CID),"cancel A 101",p("B",1,49000,500)]),
    ("newest_filled","AB",[p("A",0,49000,500,2,0,CID),p("A",0,49001,500,2,0,CID),p("B",1,49001,500),"cancel A 100"]),
    ("older_at_better_price","AB",[p("A",0,49001,500,2,0,CID),p("A",0,49000,500,2,0,CID),"cancel A 101"]),
]
KEEP=("scenario","> ","reply","level","client")


def lines():
    image=r.x.load_image()
    out=["target "+hashlib.sha256(image.blob).hexdigest()]
    for case in CASES:
        w,got,_=v.run(image,case)
        out+=[l for l in got if l.startswith(KEEP)]
    return out


def main():
    got="\n".join(lines())+"\n"
    log=HERE/"probe.log"
    if "--check" in sys.argv:
        if log.read_text()!=got: sys.exit("probe.log differs from the replay")
        print("ok",hashlib.sha256(got.encode()).hexdigest())
    else:
        log.write_text(got); sys.stdout.write(got)


if __name__=="__main__":
    main()
