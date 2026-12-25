"""RE-010 spot whole call with fees. The world of
RE-010-node115-spot-whole-call (node #115 spot placement 0x58fe4d0, engine
0x5905cf0, run whole in tools/x86_115.py) with nonzero spot fee rates in the
fee tracker at exchange +0x7d8: taker (cross) +0x78, maker (add) +0x80, as
read by 0x3c16680 (RE-010-node115-exchange-spot-fees). The "reduced" variant
also puts the base token 1 into the quote table at exchange +0x378 (a
sorted ring: cap, ptr, head, len of 16-byte rows token, halted), which
0x3d4e450 classifies as class 1 (rate divided by five).

  python3 -B research/work-items/RE-010-node115-spot-whole-call-fees/fees.py [--save|--check] [--controls]
"""
import hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(HERE.parent/"RE-010-node115-spot-whole-call"))
import spot_replay as s
from spot_replay import x,r,require,o

VECTORS=ROOT/"src/exchange/tests/data/spot_fees_call_115.tsv"


def rates_world(taker,maker,reduced):
    class Fees(s.Spot):
        def build(self,users,funds):
            super().build(users,funds)
            self.words(self.F+0x78,x.to_bits(taker),x.to_bits(maker))
            if reduced:
                HALT=self.zero(32); self.words(self.S+0x378,2,HALT,0,2); self.words(HALT,0,0,1,0)
    return Fees


RATES=(("ordinary",0.0007,0.0004,False),("rebate",0.0007,-0.0002,False),("reduced",0.0007,0.0004,True),
       ("reduced_rebate",0.001,-0.0003,True))
SCENARIOS=("maker_partial","maker_full","taker_rests","sweep_two_levels","price_improvement","time_priority",
           "ioc","self_trade","short_quote","short_base","random_3","random_7")


def cases():
    every={c[0]:c for c in s.scenarios()}
    for tag,taker,maker,reduced in RATES:
        for name in SCENARIOS:
            n,users,funds,ops=every[name]
            yield (f"{name}+{tag}",users,funds,ops),(taker,maker,reduced)


def header(case,rates):
    taker,maker,reduced=rates
    return s.header(*case[:3])+f" rates={x.to_bits(taker):016x},{x.to_bits(maker):016x},{int(reduced)}"


def run(image,case,rates,patches=None):
    w,lines=s.run(image,case,patches,rates_world(*rates))
    lines[0]=header(case,rates)
    return w,lines


def main():
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301","node #115")
    lines=[]; blocks=[]; changed=0
    every={c[0]:c for c in s.scenarios()}
    for case,rates in cases():
        _,got=run(image,case,rates); lines+=got; blocks.append(got)
        _,plain=s.run(image,every[case[0].split("+")[0]])
        changed+=got[1:]!=plain[1:]
    text="\n".join(lines)+"\n"
    if "--save" in sys.argv: VECTORS.write_text(text)
    elif "--check" in sys.argv: require(VECTORS.read_text()==text,"vectors drift")
    print(f"sequences {len(blocks)} lines {len(lines)} differing from the zero-rate run {changed}")
    print("vectors sha256",hashlib.sha256(text.encode()).hexdigest())


if __name__=="__main__":
    main()
