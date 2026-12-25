"""Additional CFI models from compiler evidence and redacted exterior records."""
import json
from pathlib import Path
import struct
from outside import instructions, call_sites, check, one, word, lsda_length
from predict import PC, frame, match, runtime, HERE


def encode(n):
    out=bytearray()
    while n>=128:
        out.append(n&127|128)
        n>>=7
    out.append(n)
    return bytes(out)


def widen(compiler,original):
    """Model the one-byte call expansion, without changing any code."""
    a=instructions(bytes.fromhex(compiler["body"]),0)
    b=instructions(bytes.fromhex(original["body"]),0)
    ends={415:416}
    for x,y in zip(a,b,strict=True):
        check(x.mnemonic==y.mnemonic and y.address==x.address+int(x.address>382),"collector instruction map")
        if x.address==382:
            check((x.size,y.size,x.mnemonic)==(5,6,"call"),"PLT/GOT change")
        elif x.mnemonic.startswith("j"):
            check(x.op_str==y.op_str or int(x.op_str,16)+1==int(y.op_str,16),"jump destination")
        else:
            check(x.bytes==y.bytes,"other instruction difference")
        ends[x.address]=y.address
    check([i.address for i in a if i.mnemonic=="ret"]==[332],"late CFA change")
    sites=call_sites(bytes.fromhex(compiler["lsda"]),a)
    raw=bytearray()
    for start,n,pad,action in sites:
        for x in (ends[start],ends[start+n]-ends[start],ends[pad],action):
            raw+=encode(x)
    data=bytes.fromhex("ffff01")+encode(len(raw))+raw
    data+=bytes((-len(data))%4)
    ff=bytearray.fromhex(compiler["fde"])
    check(word(ff,12)==415 and len(a)==91,"collector extent")
    struct.pack_into("<I",ff,12,416)
    return dict(**original,cie=compiler["cie"],fde=ff.hex(),lsda=data.hex())


def numeric(plain,original):
    # The original register's compiler export records the unplaced CFI
    # opcodes without final DW_CFA_nop padding.
    old=one(r for r in json.loads((HERE/"previous.json").read_bytes()) if r["start"]==PC["uint"])
    desc=old["relocations"]
    row=json.loads(Path(desc["path"]).read_bytes())
    for k in desc["pointer"][:-1]:
        row=row[k]
    check(row["augmentation"]=="zR" and row["lsda"]=="" and row["body_sha256"]==old["source"]["body_sha256"],
          "unsigned writer CFI")
    raw=bytearray(17)+bytes.fromhex(row["cfi"])
    raw+=bytes((-len(raw))%4)
    struct.pack_into("<I",raw,0,len(raw)-4)
    struct.pack_into("<I",raw,12,len(original["body"])//2)
    return dict(**original,cie=plain["cie"],fde=raw.hex(),lsda="")


def visitors(v,compiler,original):
    # A separate, weaker model. Both 2236-byte exterior decoders have
    # identical exception bytes, CFA program and instruction extents.
    options=set()
    for p in match(v,original):
        start=v.starts[p]
        ff=bytearray(v.at(start,word(v.at(start,4,".eh_frame"))+4,".eh_frame"))
        check(ff[16]==4 and word(ff,12)==2236,"peer visitor span")
        pos=start+17+word(ff,17)
        ls=v.at(pos,lsda_length(v.at(pos,8,".gcc_except_table")),".gcc_except_table")
        ff[4:12]=bytes(8)
        ff[17:21]=bytes(4)
        options.add((ff.hex(),ls.hex()))
    fde,lsda=one(options)
    return dict(**original,cie=compiler["cie"],fde=fde,lsda=lsda)


def supplementary(v,objects,roots):
    rt=runtime(v)
    return {key:frame(v,rt,PC[key],obj) for key,obj in {
        "uint":numeric(objects["base64"],roots["uint"]),
        "tree_collect":widen(objects["tree_direct"],roots["tree_collect"]),
        "any":visitors(v,objects["sort"],roots["any"])}.items()}
