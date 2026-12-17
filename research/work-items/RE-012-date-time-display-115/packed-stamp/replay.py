"""Static node reads and local Rust only. Invoke from repository root."""
from pathlib import Path
from hashlib import sha256
import re
import subprocess
from tempfile import TemporaryDirectory

node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = sha256(image).hexdigest()
assert __debug__ and sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3906 Linux x86-64 #115", sha)


def run(*args):
    return subprocess.check_output(args, text=True)


print(run("rustc", "-Vv"), run("objdump", "--version").splitlines()[0])
frames = run("readelf", "-wf", node)
rela = run("readelf", "-rW", node)
for slot, dest in [(0x64e1158,0x1628bc0), (0x64e1160,0x162a760),
                   (0x64df620,0x1680cbf), (0x64df6f0,0x1680500),
                   (0x64e02e0,0x1688c00), (0x6405468,0x434576)]:
    line, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{dest:x}$", rela, re.M)
    print(line)


def compare(root, obj, symbol, va, end, bindings, differences):
    hit, = [x for x in frames.splitlines() if f"pc={va:016x}..{end:016x}" in x]
    print(hit)
    dis = run("objdump", "-d", "-Mintel", "--start-address="+hex(va),
              "--stop-address="+hex(end), node)
    print(dis)
    target = bytes.fromhex("".join(re.findall(r"^ +[0-9a-f]+:\t([0-9a-f ]+)\t", dis, re.M)))
    assert len(target) == end-va
    assert f"0000000000000000 {len(target):016x} T {symbol}" in run("nm","-S",obj)

    def extract(section):
        run("objcopy","-O","binary","-j",section,obj,root/"raw")
        return (root/"raw").read_bytes()

    section = ".text."+symbol
    raw = extract(section)
    assert len(raw) == len(target)
    print("ET_REL",raw.hex())
    print("source",sha256(raw).hexdigest(),"target",sha256(target).hexdigest())
    records = run("objdump","-r","-j",section,obj)
    print(records.replace(str(obj.resolve()),obj.name))
    rows = re.findall(r"^([0-9a-f]+) +(R_X86_64_\w+) +(\S+)-0x0000000000000004$", records, re.M)
    assert len(rows) == len(bindings) == records.count("R_X86_64_")
    mask = set()
    for (offset, kind, name), (expected, dest, fragment) in zip(rows,bindings):
        pos = int(offset,16)
        assert expected == pos and fragment in name and raw[pos:pos+4] == bytes(4)
        assert kind == ("R_X86_64_PC32" if dest < 0x64df000 else "R_X86_64_GOTPCREL")
        resolved = va+pos+4+int.from_bytes(target[pos:pos+4],"little",signed=True)
        assert resolved == dest
        print(hex(pos),hex(dest))
        mask.update(range(pos,pos+4))
        if dest in (0x46bfcb,0x459860):
            if dest == 0x459860:
                assert any(row.split() == ["0000000000000000","l","O",".rodata.cst8","0000000000000008",name]
                           for row in run("objdump","-t",obj).splitlines())
            data = extract(name if dest == 0x46bfcb else ".rodata.cst8")
            assert len(data) == (733 if dest == 0x46bfcb else 8)
            assert data == image[dest:dest+len(data)]
            print("data",data.hex())
        if dest == 0x6405468:
            print("panic location differs",extract(name).hex(),image[dest-8192:dest-8192+24].hex())
    def diff(candidate):
        assert len(candidate) == len(target)
        return {i for i,(a,b) in enumerate(zip(candidate,target)) if a!=b} - mask
    assert diff(raw) == differences
    print(symbol,"raw equal",sum(a==b for a,b in zip(target,raw)),len(raw),
          "unmasked differences",[(hex(i),raw[i],target[i]) for i in sorted(differences)])
    if differences:
        assert raw[0x25:0x2d].hex()=="81fbdc0200000f87"
        assert target[0x25:0x2d].hex()=="81fbdd0200000f83"
    for i in set(range(len(raw))) - mask - differences:
        assert diff(raw[:i]+bytes([raw[i]^1])+raw[i+1:]) != differences
    print("mutation controls passed",len(raw)-len(mask)-len(differences))


with TemporaryDirectory(dir="work") as tmp:
    root = Path(tmp)
    flags = ["rustc","--edition=2024","-O","--crate-type=rlib"]
    deps = []
    for stem in ("clock_writer","date_writer","stamp_writer"):
        src = Path("src/node115-date-time-display/src")/(stem+".rs")
        print(src,sha256(src.read_bytes()).hexdigest())
        opts = deps if stem == "stamp_writer" else []
        obj = root/(stem+".o")
        for out in (obj,root/"other.o"):
            run(*flags,src,*opts,"--emit=obj","-o",out)
        assert obj.read_bytes() == out.read_bytes()
        print("two identical objects",sha256(obj.read_bytes()).hexdigest())
        run(*flags,src,*opts,"--out-dir",root)
        deps.extend(["--extern",f"{stem}={root}/lib{stem}.rlib"])
    compare(root,root/"date_writer.o","write_date",0x1628bc0,0x1628dcf,
            [(0x34,0x46bfcb,"5DELTA"),(0x114,0x64e02e0,"3num3implNtB9_7Display"),
             (0x127,0x459860,".Lanon"),(0x138,0x64df6f0,"4core3fmt5write"),
             (0x1fd,0x6405468,".data.rel.ro"),(0x20b,0x64df620,"panic_bounds_check")],
            {0x27,0x2c})
    compare(root,obj,"write_stamp",0x156d7f0,0x156d838,
            [(12,0x64e1158,"write_date"),(68,0x64e1160,"write_clock")],set())
    run("rustc","--edition=2024","-O",Path(__file__).with_name("check.rs"),
        "-L",root,*deps,"-o",root/"test")
    (root/"delta").write_bytes(image[0x46bfcb:0x46bfcb+733])
    print(run(root/"test",root/"delta").rstrip())
