"""Static formatter and cursor projection, executed against the offline Rust server."""
import json
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
common = here.parent / "named-missing-position"
api = runpy.run_path(str(common / "check.py"))
base = api["base"]
imm, template = api["imm"], api["template"]

def trace():
    api["trace"]()
    api["inspect"]([0x173f540,0x16fd060,0x1702c60,0x16ef310,0x167afd0,0x5c56b60,
                    0x5c54c30,0x5c57950,0x5c55110,0x5c4f380,0x5c4f100,0x5c4f180,0x1689750],[
        (0x173f57c,0x173f58f),(0x173f5b5,0x173f64d),(0x173f745,0x173f761),
        (0x16fd082,0x16fd0f2),(0x16fd129,0x16fd14b),(0x16fd191,0x16fd1a9),
        (0x1707b02,0x1707b36),(0x1702cee,0x1702cf7),(0x1702e76,0x1702eb9),
        (0x1702f0d,0x1702f21),(0x1703270,0x170327c),(0x1703316,0x1703320),
        (0x17031ef,0x17031fc),(0x5c56c57,0x5c56d06),(0x16ef31b,0x16ef340),
        (0x16ef3e8,0x16ef418),(0x167afde,0x167b051),(0x167b0ec,0x167b120),
        (0x5c54c30,0x5c54c8e),(0x5c57950,0x5c57960),(0x5c55117,0x5c55128),
        (0x5c551ac,0x5c551d0),(0x5c4f380,0x5c4f397),(0x5c4f590,0x5c4f5cd),
        (0x5c4f100,0x5c4f113),(0x5c4f180,0x5c4f197)])
    for a,b in [(0x173f61d,0x16fd060),(0x173f647,0x173f745),(0x173f75c,0x173f9b0),
                (0x16fd0e5,0x1702c60),(0x1707b1f,0x1702c60),(0x1702f17,0x16ef310),
                (0x16ef33a,0x16ef3e8),(0x17031f2,0x173ed60),(0x167afe8,0x167b028)]:
        assert imm(a)==b
    for a,b in [(0x1702ea7,0x5c56b60),(0x16ef329,0x167afd0),(0x16ef40a,0x5c54c30),
                (0x5c54c58,0x5c55110),(0x5c551c2,0x5c4f380),(0x5c4f10d,0x1689750),
                (0x16ef3f7,0x47d5b3)]:
        assert base["slot"](a)==b
    assert base["table"](0x945134,6)[imm(0x16ef3f2)]==0x5c4f590
    assert imm(0x173f581)==91 and imm(0x1702cee)==34
    row,=[r for r in base["relocs"] if r.startswith("000000000640b6d8 ")]
    print(row)
    assert row.endswith("5c4f180")
    length=int.from_bytes(api["read"](0x640b6b8,8),"little")
    label=api["read"](0x47d5b3,length)
    print(length,label.hex())
    assert label==b"a valid hex string"
    return label.decode()

def compare(rows):
    suffix=template(0x173fa39,23)
    message=api["literal"](0x173fa78,imm(0x173fa84)).decode()
    code=imm(0x173fa8c)-2**32
    cases=[]
    changed=0
    for value,detail,through in rows:
        for pad in ["","  ","\r\n\t"," "*128]:
            for start,tail in [("[",",0]"),('{"bytes":',',"bytes":[]}'),
                             ('{"é":"界","b\\u0079tes":','}')]:
                params=start+pad+value+" \n "+tail
                consumed=("" if start=="[" else start)+pad+through
                lines=consumed.encode().split(bytes([imm(0x5c56944)]))
                data=suffix.format(detail,len(lines),len(lines[-1]))
                changed+=start=="[" and len(lines)==1
                request='{"id":7,"method":"eth_sendRawTransaction","params": '+params+'}'
                response=json.dumps(dict(jsonrpc="2.0",id=7,error=dict(code=code,message=message,data=data)),
                                    separators=(',',':'),ensure_ascii=False)
                cases.append((request,response))
    print("including opening bracket changes",changed,"of",len(cases))
    for n in [3,len(cases)]:
        cases.append(tuple('['+','.join(pair[k] for pair in cases[:n])+']' for k in range(2)))
    api["compare"](common,cases)

if __name__=="__main__":
    label=trace()
    outer=template(0x5c54c78,31)
    string=template(0x5c4f5b6,10)
    rows=[]
    for text in ["f","0x1","gg","0X00","0xzz","é","界","a\nb","a\tb",'"',"\\","0"*128+"xy"]:
        for raw in sorted({json.dumps(text,ensure_ascii=False),json.dumps(text),
                           '"'+''.join('\\u%04x'%ord(c) for c in text)+'"'}):
            debug=json.dumps(text,ensure_ascii=False)
            rows.append((raw,outer.format(string.format(debug),label),raw))
    compare(rows)
