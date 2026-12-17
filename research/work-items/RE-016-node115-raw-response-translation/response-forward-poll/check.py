"""Static #115 poll observations and rebuilt EVM RPC comparison. Run from root."""
from pathlib import Path
import runpy
import subprocess as sp
import json

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent / "response-result-selection/check.py"))
inspect, imm, ins, read, sha = (base[k] for k in ("inspect","imm","ins","read","sha"))


def compare(probe, cases):
    root = Path("src/evm-rpc")
    out = Path("work/rpc-forward-poll")
    for f in [root/"Cargo.lock",root/"Cargo.toml",root/"src/forwarder.rs",probe]:
        print(sha(f.read_bytes()),f.relative_to(Path.cwd()) if f.is_absolute() else f)
    for cmd in [["rustc","-V"],["cargo","build","--release","--offline","--locked",
                "--target-dir",out,"--manifest-path",root/"Cargo.toml"],
                ["rustc","--edition=2024","-O",probe.relative_to(Path.cwd()),
                 "--extern",f"evm_rpc={out}/release/libevm_rpc.rlib",
                 "-L",f"dependency={out}/release/deps","-o",out/"probe"]]:
        print(*cmd)
        print(sp.check_output(cmd,text=True).strip())
    payload = "".join(x.encode().hex()+"\n" for x,y in cases).encode()
    output = sp.check_output([out/"probe"],input=payload)
    lines = output.decode().splitlines()
    assert len(lines)==len(cases)
    diff = [(x,y,z) for (x,y),z in zip(cases,lines) if y!=z]
    print(json.dumps(dict(cases=len(cases),mismatches=len(diff),input_sha=sha(payload),
                          output_sha=sha(output),first=diff[:2])))
    assert not diff


def message(kind):
    addr = 0x174c812 if kind == imm(0x174c80e) else 0x174c819
    loc = addr + ins[addr].size + ins[addr].disp
    length = ins[0x174c7f1].disp + 2*(kind == imm(0x174c7ea))
    raw = read(loc,length)
    print(hex(loc),len(raw),raw.hex())
    return raw.hex()


def run():
    inspect([0x1707010,0x1700bd0,0x17480e0,0x174c7b0],
            [(0x1707027,0x170709b),(0x1707628,0x1707688),(0x1700c1f,0x1700d29),
             (0x174a891,0x174a89b),(0x174a99a,0x174a9a3),(0x174ab49,0x174ab82),
             (0x174acd1,0x174ad45),(0x174ade1,0x174ae1b),(0x174aecb,0x174af47),
             (0x174c7bf,0x174c85c),(0x174c8ab,0x174c8c6)])
    assert [imm(a) for a in (0x174ab57,0x1700c1f,0x1707095,0x1707686,0x170708d,
            0x1700c35,0x1700cfc,0x1700d13,0x174ab6c,0x174ace8,0x174af02)] == [
            0x1700bd0,0x1707010,0x1707672,0x1707628,0x1707633,0x1700cd6,22,
            0x16ffc80,0x174ad81,0x174c7b0,0x17023b0]
    assert imm(0x1707027)==imm(0x1700c24)+1==imm(0x174a891)+1
    assert ins[0x174ab64].disp==ins[0x1700c2e].disp==1
    assert ins[0x174c820].mnemonic=="cmove"
    tag, packed = imm(0x174aced),imm(0x174ad19)
    assert imm(0x174acf6)==0
    fail = f"{tag}/{packed&0xffffffff}/{packed>>32}/"+message(imm(0x174acd1))
    print("local failure",fail)
    assert fail=="2/7/-32000/"+b"Invalid transaction response.".hex()
    mask = imm(0x1700c9f)
    assert mask==imm(0x1707048)
    cases = [(v,fail) for v in [""," ", "{}", "null","[]","1","false",'"x"',"{",
             '{"result":null}', '{"error":{}}', '{"error":[0,"a",1,2]}']]
    for i in range(16):
        h = bytes(range(i,i+32)).hex()
        for body,result in [('{"result":"0x'+h+'"}',str(imm(0x174ae0a))+h),
                            ('{"error":[-32602,"bad",{"n":1}]}',
                             "1/5/-32602/626164/"+b'{"n":1}'.hex()),
                            ('{"error":[4,"x",null]}',"2/7/4/78")]:
            cases.extend((body[:n],fail) for n in range(len(body)))
            for c in range(128):
                expected = result if c<=imm(0x1700cb5) and mask>>c&1 else fail
                cases.extend([(body+" \n"+chr(c),expected),(chr(c)+body,expected)])
    cases = list(dict.fromkeys(cases))
    assert len(dict(cases))==len(cases)
    compare(here/"probe.rs",cases)


if __name__=="__main__":
    run()
