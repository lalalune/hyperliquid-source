"""Read #115 statically. Only execute the rebuilt offline server probe."""
import json
import runpy
import subprocess as sp
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parents[1]/"RE-016-node115-raw-response-translation/response-result-selection/check.py"))
inspect, imm, ins, read, sha = (base[k] for k in ("inspect","imm","ins","read","sha"))
def trace():
    inspect([0x16b3dd0,0x16ffb20,0x1707920,0x1700a10,0x1742090,0x5c53f00,
             0x173ed60,0x17009c0,0x5c56920,0x5c54800,0x173f9b0,0x5c54e90],
            [(0x16b3f13,0x16b3f70),(0x16b43eb,0x16b440c),(0x16ffb67,0x16ffb80),
             (0x1707a10,0x1707a35),(0x1707a7c,0x1707aae),(0x1707ce9,0x1707cf7),
             (0x1707d42,0x1707e10),(0x1707e42,0x1707e50),(0x1707e74,0x1707e78),
             (0x1707e94,0x1707e9d),(0x1707fb6,0x1707fc6),(0x1700a10,0x1700ab6),
             (0x1742090,0x17420fe),(0x5c53f1c,0x5c53f43),(0x5c5425c,0x5c542cb),
             (0x173ed60,0x173ed8f),(0x17009c0,0x17009ee),(0x5c56920,0x5c569a9),
             (0x5c54800,0x5c5484e),(0x173f9f7,0x173fa96),(0x5c54e90,0x5c54ebb)])
    for a,b in [(0x16b3f57,0x16ffb20),(0x16ffb6c,0x1707920),(0x1707cf1,0x1707d42),
                (0x1707d84,0x1742090),(0x1707de7,0x1700a10),(0x1707fbc,0x173ed60),
                (0x173ed74,0x17009c0),(0x17009d6,0x5c56920),(0x16b43f8,0x173f9b0),
                (0x173fa91,0x17024e0)]:
        assert imm(a)==b
    for a,b in [(0x17420f8,0x5c53f00),(0x17009e8,0x5c54800),(0x173fa0b,0x5c54e90)]:
        assert base["slot"](a)==b
    assert base["table"](0x945f00,1)==[0x5c54ea3]
    assert imm(0x1700a8b)==ord('}') and imm(0x5c56944)==imm(0x5c56986)==10
    assert literal(0x5c53f1c,9)==b' at line '

def literal(a,n):
    i=ins[a]
    addr=a+i.size+i.disp
    raw=read(addr,n)
    print(hex(addr),raw.hex())
    return raw

def template(a,n):
    raw=literal(a,n)
    pieces=[]
    while raw[0]:
        size=raw[0]
        pieces.append('{}' if size==192 else raw[1:size+1].decode())
        raw=raw[1 if size==192 else size+1:]
    return ''.join(pieces)

def expected(fmt,consumed):
    field=literal(0x1707d42,imm(0x1707a7c)).decode()
    detail=template(fmt,24).format(field)
    suffix=template(0x173fa39,23)
    message=literal(0x173fa78,imm(0x173fa84)).decode()
    code=imm(0x173fa8c)-2**32
    def response(prefix):
        lines=prefix.encode().split(bytes([imm(0x5c56944)]))
        data=suffix.format(detail,len(lines),len(lines[-1]))
        return json.dumps(dict(jsonrpc="2.0",id=7,error=dict(code=code,message=message,data=data)),
                          separators=(',',':'), sort_keys=True)
    cases=[]
    for params,prefix in consumed:
        request='{"id":7,"method":"eth_sendRawTransaction","params": \n '+params+'  }'
        cases.append((request,response(prefix)))
    for size in [2,7,len(cases)]:
        cases.append(tuple('['+','.join(pair[k] for pair in cases[:size])+']' for k in range(2)))
    return cases

def compare(here,cases):
    root=Path("src/evm-rpc")
    out=Path("work/rpc-named")
    probe=here/"probe.rs"
    for f in [root/"Cargo.lock",root/"src/handlers.rs",root/"src/forwarder.rs",
              base["src"]/"lib.rs",probe]:
        print(sha(f.read_bytes()),f.relative_to(Path.cwd()) if f.is_absolute() else f)
    print(sp.check_output(["rustc","-V"],text=True).strip())
    build = ["cargo","build","--release","--offline","--locked","--message-format=json",
             "--target-dir",out,"--manifest-path",root/"Cargo.toml"]
    print(*build)
    records = [json.loads(line) for line in sp.check_output(build,text=True).splitlines()]
    cmd = ["rustc","--edition=2024","-O",probe.relative_to(Path.cwd())]
    for name in ["evm_rpc","global_constants"]:
        lib, = [Path(f) for r in records if r["reason"]=="compiler-artifact"
                and r["target"]["name"]==name for f in r["filenames"] if f.endswith(".rlib")]
        cmd += ["--extern",f"{name}={lib.relative_to(Path.cwd())}"]
    cmd += ["-L",f"dependency={out}/release/deps","-o",out/"probe"]
    print(*cmd)
    sp.check_call(cmd)
    payload = "".join(x+"\0" for x,y in cases).encode()
    output = sp.check_output([out/"probe"],input=payload)
    lines = output.decode().splitlines()
    assert len(lines)==len(cases)
    diff = [(x,y,z) for (x,y),z in zip(cases,lines) if y!=z]
    print(json.dumps(dict(cases=len(cases),mismatches=len(diff),input_sha=sha(payload),
                          output_sha=sha(output),first=diff[:1]), sort_keys=True))
    assert (len(diff)>0 if "--before" in sys.argv else not diff)
    if "--before" not in sys.argv:
        count=sum(y.replace(" column "," columN ")!=z for (_,y),z in zip(cases,lines))
        assert count==len(cases)
        print("corrupt template detected",count)

if __name__=="__main__":
    trace()
    objects=['{'+ws+body+pad+'}' for ws in ['', ' ','\n','\r\n\t']
             for body in ['', '"Bytes":[]','"nested":{"bytes":0}','"é":"界"',
                          '"params":[],"b\\u0079te":1','"bytes ":true']
             for pad in ['', '\t','\r','\n  ',' '*128]]
    compare(here,expected(0x1707d75,[(x,x) for x in objects]))
