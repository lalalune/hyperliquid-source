"""Whole unlinked alloc FromIterator body versus both conversion FDEs. MIT."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from elfview import View

def sha(b):
    return hashlib.sha256(b).hexdigest()

target = View("artifacts/node/115/hl-node")
digest = sha(target.b)
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
src = Path("src/node115-fee-active-scaling/lib.rs")
flags = ["rustc", "--edition=2021", "--crate-name=node115_fee_active_scaling",
         "--crate-type=rlib", "-O", "-Ccodegen-units=16", "-Clto=off"]
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"lib.rlib"
    builds = []
    for _ in range(2):
        subprocess.run(flags+[src, "-o", lib], check=True)
        subprocess.run(["ar", "x", "lib.rlib"], cwd=tmp, check=True)
        candidates = []
        for obj in Path(tmp).glob("*.o"):
            view = View(obj)
            for section, (_,off,size) in view.sections.items():
                if section.startswith(".text.") and "BTreeMap" in section and "FromIterator" in section:
                    candidates.append((section,view.b[off:off+size],".rela"+section in view.sections))
            view.b.close()
            view.file.close()
        body, = candidates
        builds.append(body)
    assert builds[0]==builds[1]
    name,code,reloc=body
    for start in [0x3880090,0x387df20]:
        lo,hi=target.fde(start)
        assert lo==start
        raw=target.read(lo,hi-lo)
        print(json.dumps(dict(label="volume promotion FromIterator",dependency="Rust alloc BTreeMap",
              target_sha256=digest,va=hex(lo),target_size=len(raw),target_body_sha256=sha(raw),
              flags=flags,source_sha256=sha(src.read_bytes()),body_size=len(code),section=name,
              offset=0,compiler_hex=code.hex(),raw_equal=raw==code,relocations_pending=reloc,
              builds=2,first_difference=next((i for i,(a,b) in enumerate(zip(raw,code)) if a!=b),None))))
