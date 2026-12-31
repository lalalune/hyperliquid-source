"""RE-006 (#3915). Rust model of the node #115 activation 0x58f1c20 of stored
(trigger) orders, checked against the target lines of
RE-006-i3915-trigger-activation.

  python3 -B research/work-items/RE-006-i3915-activation-model/verify.py               # static facts + vector copy
  python3 -B research/work-items/RE-006-i3915-activation-model/verify.py --cargo       # + the Rust comparison
  python3 -B research/work-items/RE-006-i3915-activation-model/verify.py --mutations   # + the Rust mutation controls

Nothing is executed natively; cargo builds and tests the reconstruction offline.
"""
import argparse,hashlib,json,re,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
sys.path.insert(0,str(ROOT/"tools"))
import x86_115 as x

TARGET="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE=ROOT/"research/work-items/RE-006-i3915-trigger-activation/vectors.tsv"
COPY=ROOT/"src/exchange/tests/data/activate_trigger_115.tsv"
MODEL=ROOT/"src/exchange/src/perp_activation.rs"
CARGO="cd src/exchange && CARGO_TARGET_DIR=%s cargo test --offline --test whole_call_115 %s 2>&1"
# Rust edits that must each make operations differ (name, original, edited).
MUTATIONS=[
 ("owner lookup ignores the persistent user state","if !self.perp_books.get(&asset).is_some_and(|b| b.has_owner(&user)) {","if !self.open_orders.perp_stored.contains_key(&(asset, user)) {"),
 ("market trigger inserted at its limit","let price = if condition.is_market {","let price = if false && condition.is_market {"),
 ("resting activated order forgets its description","self.open_orders.perp_triggered.insert((asset, oid), description);","let _ = description;"),
 ("own closing status keeps the plain description","own.description = description;","let _ = (own, description);"),
 ("sell checks m instead of max(o, m)","Side::Ask => best >= slippage,","Side::Ask => false,"),
 ("reduce-only check skipped","            if !closing {\n                return reject(","            if false && !closing {\n                return reject("),
 ("refusal text opp/limit swapped","opposite: take_best && best != slippage,","opposite: !(take_best && best != slippage),"),
]


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def require(ok,what):
    if not ok: raise SystemExit("FAIL: "+what)


def q(image,a): return struct.unpack("<Q",image.blob[image.offset(a):image.offset(a)+8])[0]
def d(image,a): return struct.unpack("<d",image.blob[image.offset(a):image.offset(a)+8])[0]


def relative_addend(blob,slot):
    """Addend of the R_X86_64_RELATIVE entry for `slot` in the ELF .rela sections."""
    shoff,=struct.unpack_from("<Q",blob,0x28); shentsize,shnum=struct.unpack_from("<HH",blob,0x3a)
    for i in range(shnum):
        h=shoff+i*shentsize; kind,=struct.unpack_from("<I",blob,h+4)
        if kind!=4: continue  # SHT_RELA
        off,size,_,_,_,ent=struct.unpack_from("<QQIIQQ",blob,h+0x18)
        for e in range(off,off+size,ent):
            r_off,info,add=struct.unpack_from("<QQq",blob,e)
            if r_off==slot and info&0xffffffff==8: return add
    return None


def static(image):
    out={}
    # 0x58f2874 / 0x58f287e load the factor by the side flag r15b (1 = sell).
    out["factor_buy"]=d(image,0x459400); out["factor_sell"]=d(image,0x459788)
    require((out["factor_buy"],out["factor_sell"])==(1.1,0.9),"slippage factors")
    require(out["factor_buy"]==1.0+0.1 and out["factor_sell"]==1.0-0.1,"market_bound factors")
    slot=0x64e1890; out["round_slot"]=hex(slot); out["round"]=hex(relative_addend(image.blob,slot) or 0)
    require(out["round"]=="0x63efe40","round slot")
    out["texts"]={hex(a):image.blob[image.offset(a):image.offset(a)+n].decode() for a,n in ((0x937fea,5),(0x937fef,3))}
    require(out["texts"]=={"0x937fea":"limit","0x937fef":"opp"},"refusal texts")
    out["price_check_slot"]=hex(relative_addend(image.blob,0x64e5a70) or 0)
    require(out["price_check_slot"]=="0x4488e00","price check slot")
    from capstone import Cs,CS_ARCH_X86,CS_MODE_64
    lo,hi=0x58f284b,0x58f2b04
    body=image.blob[image.offset(lo):image.offset(hi)]
    ins=[(i.address,i.mnemonic,i.op_str) for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(body,lo)]
    text=[f"{a:#x} {m} {o}" for a,m,o in ins]
    out["range"]=dict(start=hex(lo),end=hex(hi),sha256=hashlib.sha256(body).hexdigest(),instructions=len(ins))
    need=["0x58f2896 call qword ptr [rip + 0xbeeff4]",   # round
          "0x58f291b call 0x5a01110",                     # tick
          "0x58f2947 inc rdx",                            # one tick up ...
          "0x58f2958 cmove rdx, rax",                     # ... only for a sell (r13b set)
          "0x58f2981 call 0x50eb690",                     # best prices
          "0x58f2999 cmove r14, rbx",                     # no opposite: m
          "0x58f29a4 setb al",                            # o < m
          "0x58f29a7 xor al, r13b",                       #   flipped for a sell
          "0x58f29af cmove r14, rbx",                     # not chosen: m
          "0x58f29c4 cmovne r15, rax",                    # "opp" when o chosen and o != m
          "0x58f2a0a call qword ptr [rip + 0xbf3060]",    # 0x4488e00
          "0x58f2ac5 lea rax, [rax*2 + 3]"]               # text length 3 or 5
    missing=[n for n in need if n not in text]
    require(not missing,"instructions %r"%missing)
    out["instructions"]=need
    return out


def cargo(target,filter=""):
    r=subprocess.run(CARGO%(target,filter),shell=True,cwd=ROOT,capture_output=True,text=True)
    return r.stdout


def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--cargo",action="store_true")
    ap.add_argument("--mutations",action="store_true"); ap.add_argument("--save",action="store_true")
    ap.add_argument("--target-dir",default=str(ROOT/"work/target")); a=ap.parse_args()
    image=x.load_image()
    require(hashlib.sha256(image.blob).hexdigest()==TARGET,"node #115")
    records=json.loads((HERE/"records.json").read_text(), object_pairs_hook=_strict_object_pairs_219_0004) if (HERE/"records.json").exists() else {}
    fresh=dict(sha256=TARGET,static=static(image))
    src=hashlib.sha256(SOURCE.read_bytes()).hexdigest(); cp=hashlib.sha256(COPY.read_bytes()).hexdigest()
    require(src==cp,"the test data is not a copy of the target vectors")
    fresh["vectors"]=dict(path=str(COPY.relative_to(ROOT)),sha256=cp,
                         operations=sum(1 for l in COPY.read_text().splitlines() if l.startswith("> ")),
                         activations=sum(1 for l in COPY.read_text().splitlines() if l.startswith("> activate")))
    if a.cargo:
        out=cargo(a.target_dir)
        tests=dict(re.findall(r"^test (\S+) \.\.\. (\w+)$",out,re.M))
        require(tests and all(v=="ok" for v in tests.values()),"cargo tests %r"%tests)
        fresh["tests"]=tests
    if a.mutations:
        orig=MODEL.read_text(); rows={}
        try:
            for name,before,after in MUTATIONS:
                require(orig.count(before)==1,"mutation site "+name)
                MODEL.write_text(orig.replace(before,after))
                m=re.search(r"(\d+) of (\d+) operations differ",cargo(a.target_dir,"rust_trigger_activation"))
                require(m is not None,"mutation not detected: "+name)
                rows[name]=m.group(0)
        finally:
            MODEL.write_text(orig)
        fresh["mutations"]=rows
    for k in ("tests","mutations"):
        if k not in fresh and k in records: fresh[k]=records[k]
    body=json.dumps(fresh,indent=1,sort_keys=True)+"\n"
    if a.save: (HERE/"records.json").write_text(body)
    else: require((HERE/"records.json").read_text()==body,"record drift")
    print("ok",fresh["vectors"]["operations"],"operations,",len(fresh.get("mutations",{})),"mutations")


if __name__=="__main__":
    main()
