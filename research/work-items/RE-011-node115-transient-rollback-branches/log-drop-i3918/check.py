"""Static comparison only. Run from repository root with Python 3.12."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory
import json

here = Path(__file__).resolve().parent
source = Path("src/node115-transient-rollback-branches/comparison/log_drop.rs")
binary = Path("artifacts/node/115/hl-node")
target = binary.read_bytes()
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
digest = lambda x: sha256(x).hexdigest()
assert digest(target) == pin
va, end, got, dest = 0x29ed2b0, 0x29ed2e9, 0x64df4a0, 0x635de30
expected = target[va-4096:end-4096]

def run(*args):
    return "\n".join(line.rstrip() for line in check_output(args, text=True).splitlines())

for t in ("rustc", "ld", "objdump", "objcopy", "readelf", "python3"):
    print(run(t,"--version").splitlines()[0])
frames = run("readelf","-wf",binary).splitlines()
for a,b in [(va,end),(0x29710e0,0x29712bc),(dest,0x635ded5)]:
    line, = [l for l in frames if f"pc={a:016x}..{b:016x}" in l]
    print(line)
rel, = [l for l in run("readelf","-Wr",binary).splitlines() if l.startswith(f"{got:016x} ")]
assert rel.split()[2:] == ["R_X86_64_RELATIVE",f"{dest:x}"]
print(rel)
for a,b in [(0x2971295,0x29712bc),(va,end)]:
    print(run("objdump","-d","-Mintel",f"--start-address={a}",f"--stop-address={b}",binary))
xref = 0x29712ac
call = target[xref-4096:xref-4091]
assert call[0]==232 and xref+5+int.from_bytes(call[1:],"little",signed=True)==va

def build(d, slot=got, fn=dest):
    obj, elf = d/"log.o", d/"linked"
    run("rustc","--edition=2024","--crate-type=lib","-O","--emit=obj",source,"-o",obj)
    row, = [l for l in run("readelf","-Wr",obj).splitlines() if "GOTPCREL" in l]
    assert row.startswith("000000000000001b ") and row.endswith("free_topics - 4")
    print(row)
    run("ld","--no-relax","-e","release_log",f"-Ttext={va:#x}",
        f"--section-start=.got={slot:#x}",f"--defsym=free_topics={fn:#x}",obj,"-o",elf)
    def extract(file,section):
        run("objcopy","-O","binary","-j",section,file,d/"out")
        return (d/"out").read_bytes()
    return extract(obj,".text.release_log"),extract(elf,".text"),extract(elf,".got")

def accept(code,table):
    return code == expected and table == dest.to_bytes(8,"little")

results = []
for _ in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        results.append(build(Path(tmp)))
        raw, code, table = results[-1]
        assert accept(code,table)
        assert [i for i,(x,y) in enumerate(zip(raw,expected)) if x!=y]==list(range(27,31))
        assert int.from_bytes(code[27:31],"little",signed=True)+va+31==got
        print("object",raw.hex(),"linked",code.hex(),"slot",table.hex())
assert results[0]==results[1]
with TemporaryDirectory(dir="work") as tmp:
    for slot,fn in [(got+8,dest),(got,dest+1)]:
        _,bad,data=build(Path(tmp),slot,fn)
        assert not accept(bad,data) and (bad==code)==(slot==got)
        print("rejected",hex(slot),hex(fn),"text equal",bad==code)
for i in range(len(code)):
    bad=bytearray(code)
    bad[i]^=1
    assert not accept(bad,table)
assert not accept(code[:-1],table)
print("rejected 57 single-byte changes and truncation")
record=dict(target_sha256=pin, component="evm", label="release_log", start=va,end=end,
            size=len(code),offset=0,source=str(source),source_sha256=digest(source.read_bytes()),
            object_sha256=digest(raw),object_mismatch_offsets=[27,28,29,30],
            linked_sha256=digest(code),target_body_sha256=digest(expected),
            raw_linked_equal=True,matched_bytes=len(code),masks=[],builds=2,
            caller=xref,got=got,relative_addend=dest,dependency="external allocator and dynamic tail dispatch unresolved")
for name,data in [("compiler.hex",code.hex()+"\n"),("records.json",json.dumps(record,indent=2)+"\n")]:
    path=here/name
    if path.exists():
        assert path.read_text(encoding="utf-8")==data
    else:
        path.write_text(data, encoding="utf-8")
print(json.dumps(record))
