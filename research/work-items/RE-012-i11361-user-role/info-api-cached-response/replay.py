"""Compare fresh and cached responses with the #115 reply selector."""
from pathlib import Path
import hashlib, platform, runpy, subprocess
import capstone

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).resolve().parent
source = here.parent / "info-api-fresh-selection"
writer = Path("research/work-items/RE-015-i3921-info-reply-bytes-115/verify.py")
api = runpy.run_path(str(writer))
img = api["X"].load_image()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(img.blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 #3921 Linux x86-64 #115", sha(img.blob), platform.python_version(), capstone.__version__)
print("python3 -B", here.relative_to(Path.cwd()) / "replay.py")
print(subprocess.check_output(["rustc","+1.95.0","-V"],text=True).strip())
for path in (writer,Path("src/info-api/src/cached_role.rs"),Path("src/info-api/Cargo.lock")):
    print(path,sha(path.read_bytes()))
raw = subprocess.check_output(["python3","-B",source/"replay.py"])
assert raw == (source/"offline.log").read_bytes()
print("fresh selector replay",sha(raw))
values = {}
for row in raw.decode().splitlines():
    parts = row.split()
    if len(parts)==4 and parts[0].isdigit() and parts[1]=="21":
        values[int(parts[0])] = bytes.fromhex(parts[3])
assert len(values)==16
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for start,regions in [
    (0x2969e50,[(0x2969f1a,0x2969f28),(0x296a0c1,0x296a10e),(0x296a146,0x296a150),(0x296a21b,0x296a25c)]),
    (0x29738e0,[(0x297578e,0x2975793),(0x2975bf2,0x2975c19),(0x29765a6,0x2976623)]),
    (0x2f00c30,[(0x2f00c30,0x2f00c60),(0x2f010fa,0x2f01122)]),
    (0x2efddf0,[(0x2efde3e,0x2efde46)]),
    (0x2ee27b0,[(0x2ee27b0,0x2ee27cc),(0x2ee2881,0x2ee2886),(0x2ee290b,0x2ee2910)]),
]:
    _,end = img.exact_fde(start)
    offset = img.offset(start)
    data = img.blob[offset:offset+end-start]
    print("FDE",hex(start),hex(end),sha(data))
    for i in cs.disasm(data,start):
        if any(a<=i.address<b for a,b in regions):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
table = 0x2f00c59 - 0x28be6c1
off = img.offset(table) + 31*4
entry = img.blob[off:off+4]
arm = table + int.from_bytes(entry,"little",signed=True)
print("reply table",hex(table),31,entry.hex(),hex(arm))
assert arm == 0x2f010fa
def response(value,patch=None):
    tag = value[0]
    index,status,_,header,body = api["run_case"](img,"userRole",(tag,value[1:].hex()),patch)
    assert index==31 and header=="application/json"
    return f"{tag} {status} {body.decode()}"
answers = {v:response(v) for v in sorted(set(values.values()))}
expected = []
for mask in range(16):
    for phase in ["ready","119","120"]:
        value = values[0 if phase=="120" else mask]
        expected.append(f"{mask} {phase} {answers[value]}")
        print(expected[-1])
for mask,site in [(1,0x2ee2b90),(4,0x2ee2c70)]:
    v = values[mask]
    bad = response(v,{site:img.blob[img.offset(site)]^1})
    assert bad!=answers[v]
    print("detected",hex(site),bad)
for profile in ("debug","release"):
    folder = Path("work/mi24fresh") / profile
    exe = folder/"responses"
    subprocess.run(["rustc","+1.95.0","--edition=2021",here/"probe.rs","-L",f"dependency={folder}/deps","--extern",f"info_api={folder}/libinfo_api.rlib","-o",exe]+(["-O"] if profile=="release" else []),check=True)
    actual = subprocess.check_output([exe],text=True).splitlines()
    assert len(actual)==len(expected)
    for a,b in zip(actual,expected):
        assert a==b,(a,b)
    print(profile,len(actual),"exact status and body matches, tag 5 miss and two invalid tags checked")
