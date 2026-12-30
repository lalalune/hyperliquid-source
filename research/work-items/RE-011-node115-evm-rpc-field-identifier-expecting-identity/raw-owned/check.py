"""Static comparison of the two fmt::Arguments consumers in the buffered replay."""
import json
import re
import sys
from pathlib import Path
from subprocess import check_output
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "raw-syntax"))
from replay import b, decode, show, src, target, sha, md

def run(*args):
    return check_output(args, text=True)

for tool in ("cargo", "nm", "objdump", "objcopy"):
    print(run(tool, "--version").splitlines()[0])
packet = root / "raw-type"
for path in (packet/"Cargo.lock", packet/"Cargo.toml", packet/"probe.rs", src/"raw_type.rs"):
    print(path.name, sha(path.read_bytes()))
start, end = 0x5c54e00, 0x5c54e86
ref = b[start-4096:end-4096]
caller = decode(0x5c54bd0, 0x5c54c2e)[0x5c54c24]
show(caller)
assert caller.operands[0].imm == start
ins = decode(start, end)
for i in ins.values():
    show(i)
slots = [0x64df6e8, 0x64df480, 0x64df508, 0x64e14f0, 0x64df498]
edges = [(0x141e3a0,0x141e538), (0x6355830,0x63558f2), None,
         (0x5c53f00,0x5c54718), (0x141e264,0x141e279)]
rels = run("readelf", "-rW", target).splitlines()
calls = [i for i in ins.values() if i.mnemonic == "call"]
assert [i.address+i.size+i.disp for i in calls] == slots
for slot, edge in zip(slots, edges):
    row, = (r for r in rels if r.startswith(f"{slot:016x} "))
    print(row)
    if edge:
        assert "RELATIVE" in row and int(row.split()[-1],16) == edge[0]
        body = decode(*edge)
        for i in list(body.values())[:6]:
            show(i)
    else:
        assert "GLOB_DAT" in row and "memcpy@GLIBC_2.14" in row

def compare(tmp, crate, key, constructor):
    hits = []
    for obj in sorted((tmp/"release/deps").glob(f"typed-*.{crate}-*.o")):
        for row in run("nm", "-S", obj).splitlines():
            fields = row.split()
            if len(fields)==4 and key in fields[-1] and int(fields[1],16)==len(ref):
                hits.append((obj,fields[-1]))
    (obj, label), = hits
    part = tmp/crate
    section, = (r.split()[3] for r in run("objdump","-t",obj).splitlines() if r.endswith(" "+label))
    assert section.endswith(label) and not part.exists()
    check_output(["objcopy","--dump-section",f"{section}={part}",obj,tmp/"copy"])
    code = part.read_bytes()
    dis = run("objdump","-dr",obj)
    text = dis.split("<"+label+">:\n")[1].split("\n\n")[0]
    print(label, text, sep="\n")
    reloc = re.findall(r"([0-9a-f]+): R_X86_64_GOTPCREL\s+(\S+)-0x4",text)
    names = ["format_inner","malloc","memcpy",constructor,"handle_error"]
    assert len(reloc)==text.count("R_X86_64_")==len(names)
    offsets = []
    fields = []
    for (off,sym),name,i,slot in zip(reloc,names,calls,slots):
        o = int(off,16)
        assert name in sym and o==i.address-start+i.disp_offset and i.disp_size==4
        assert code[o:o+4]==bytes(4)
        offsets.extend(range(o,o+4))
        fields.append(dict(offset=o,symbol=sym,kind="R_X86_64_GOTPCREL",addend=-4,slot=hex(slot)))
    def differences(x):
        assert len(x)==len(ref)
        return [j for j in range(len(ref)) if x[j]!=ref[j]]
    diff = differences(code)
    assert diff and set(diff)<=set(offsets)
    for j in set(range(len(ref)))-set(offsets):
        damaged = bytearray(code)
        damaged[j] ^= 1
        assert set(differences(damaged))-set(offsets)=={j}
    print("single byte controls",len(ref)-len(offsets))
    return dict(label=label,address=hex(start),size=len(ref),target=sha(b),
                source_sha256=sha((src/"raw_type.rs").read_bytes()) if crate=="typed3922" else
                re.search(r'name = "serde_json".*?checksum = "(\w+)"',(packet/"Cargo.lock").read_text(encoding="utf-8"),re.S)[1],
                dependency="shared error conversion" if crate=="typed3922" else "serde_json 1.0.154 package",
                compiler_hex=code.hex(),compiler_size=len(code),offset=0,raw_equal=not diff,
                target_body_sha256=sha(ref),raw_difference_offsets=diff,relocations=fields,
                non_relocation_equal=len(ref)-len(offsets))

def build(tmp):
    print(run("cargo","rustc","--offline","--locked","-q","--manifest-path",packet/"Cargo.toml",
              "--target-dir",tmp,"--release","--config",'profile.release.lto="thin"',
              "--bin","typed","--","-Csave-temps"))
    output = run(tmp/"release/typed")
    print(output)
    assert output.endswith("syntax 96 data 77394\n")
    rows = [compare(tmp,"typed3922","5owned","from_rendered"),
            compare(tmp,"serde_json","6custom17h","make_error")]
    assert rows[0]["compiler_hex"]==rows[1]["compiler_hex"]
    return output,rows

runs = []
for _ in range(2):
    with TemporaryDirectory(dir="work") as tmp:
        runs.append(build(Path(tmp)))
assert runs[0]==runs[1]
for row in runs[0][1]:
    print(json.dumps(row))
