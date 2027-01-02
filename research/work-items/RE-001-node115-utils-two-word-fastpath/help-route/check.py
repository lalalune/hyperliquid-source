"""Static CLI factory -> synthetic help -> command or diagnostic."""
from pathlib import Path
import runpy
import subprocess

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
b = runpy.run_path(str(packet.parent/"argv-parser/check.py"))
globals().update({k:b[k] for k in "image sha native rel windows md extents struct json root".split()})
factory = runpy.run_path("tools/node115_cli_command_factory.py")
spec = json.loads((root/"RE-012-node115-cli-command-factory/spec.json").read_bytes())
names = [r["name"] for r in factory["collect"](image, spec)["commands"]]
print("RE-001 #115", sha(image), names)
bounds = {0x1630c90:0x16352c2, 0x1636460:0x1637ad1, 0x564e1a0:0x56544a9}
for a in (0x166abb0,0x1637ae0,0x1638380,0x1674d30):
    w = windows[a]
    s = w["source"]
    n = w["end"]-a
    code = Path(s["path"]).read_bytes()[s["offset"]:s["offset"]+n]
    print(hex(a), w["label"], n, sha(code))
    if not (sha(code) == s["body_sha256"] and code == native(a,n)):
        raise AssertionError()
    bounds[a] = w["end"]
extents(bounds.copy())
ops = {}
for a in (0x1630c90,0x1636460,0x1637ae0):
    for i in md.disasm(native(a,bounds[a]-a),a):
        ops[i.address] = i
    if not (i.address+i.size == bounds[a]):
        raise AssertionError()
for start,end in [(0x1630ca1,0x1630cb6),(0x1633307,0x1633394),(0x16345eb,0x1634611),
                  (0x1637fd0,0x1638024),(0x1638216,0x163825e),(0x1636474,0x163648c),
                  (0x16365c2,0x163660e),(0x163660e,0x16366b0),(0x16366b0,0x163675e),
                  (0x16371ac,0x16371e8),(0x1636872,0x163688a),(0x1637448,0x1637456),(0x16375d6,0x163760c),
                  (0x163767c,0x163768a),(0x163778d,0x16377ca)]:
    for pc,i in ops.items():
        if start <= pc < end:
            print(hex(pc),i.bytes.hex(),i.mnemonic,i.op_str)
for index,bit in [(15,29),(35,10)]:
    t = 0x46d124
    a = t+struct.unpack_from("<i",image,t+4*index)[0]
    r = list(md.disasm(native(a,8),a))[:3]
    if not ([(i.mnemonic,i.op_str) for i in r] == [
        ("shr",("rax" if index==15 else "eax")+f", 0x{bit:x}"),("and","al, 1"),("ret","")]):
        raise AssertionError()
    print(index,hex(a),bit,native(a,sum(i.size for i in r)).hex())


def edge(raw,pc):
    if not (raw[:2] == b"\xff\x15" or raw[0] == 232):
        raise AssertionError()
    q = pc+len(raw)+struct.unpack("<i",raw[-4:])[0]
    return rel[q] if len(raw)==6 else q


for pc,t in [(0x1631089,0x1637ae0),(0x1637fe6,0x166abb0),(0x1637ffc,0x166abb0),
             (0x163333e,0x166abb0),(0x163335c,0x1636460),(0x16371ac,0x1674d30),
             (0x1637684,0x1637ae0),(0x163778d,0x1638380)]:
    raw = ops[pc].bytes
    if not (edge(raw,pc)==t):
        raise AssertionError()
    print(hex(pc),raw.hex(),hex(t))
for pc,value in [(0x1633327,b"help"),(0x163801e,b"help"),(0x16365ed,b"help"),
                 (0x163663c,struct.pack("<I",592)),(0x1638249,struct.pack("<I",592)),
                 (0x1633339,struct.pack("<I",35)),(0x1636700,b"\x18")]:
    raw = ops[pc].bytes
    if not (raw.endswith(value) and not raw[:-1].endswith(value)):
        raise AssertionError()
    bad = raw.copy()
    bad[-1] ^= 1
    if not (not bad.endswith(value)):
        raise AssertionError()
    print("rejected",hex(pc),bad.hex())
if not (edge(ops[0x163335c].bytes,0x163335d)!=0x1636460):
    raise AssertionError()
a = 0x16375f8+struct.unpack("<i",ops[0x16375f1].bytes[-4:])[0]
if not (image[a:a+44] == b"The subcommand whose help message to display"):
    raise AssertionError()
print(hex(a),image[a:a+44])
d = Path("work/help-route")
(d/"src").mkdir(parents=True,exist_ok=True)
for path,out in [(packet/"probe.toml","Cargo.toml"),(packet/"probe.lock","Cargo.lock"),
                 (packet/"probe.rs","src/main.rs"),(Path("src/hl-node/src/cli.rs"),"src/cli.rs")]:
    print(out,sha(path.read_bytes()))
    (d/out).write_bytes(path.read_bytes())
(d/"src/names").write_text("\n".join(names))
cmd = ["cargo","+1.95.0","run","--offline","--locked","--quiet","--manifest-path",str(d/"Cargo.toml")]
print(*cmd)
print(subprocess.check_output(cmd).decode(),end="")
