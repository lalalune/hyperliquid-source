"""Recompile the RE-001 permission projection and measure its enclosing caller."""
import json
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/"resume-tracking"))
import replay as o

src = Path("research/work-items/RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs")
flags = "rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Crelocation-model=pie -Ccodegen-units=16 -Csave-temps".split()
o.root.mkdir()
print(src, o.sha(src.read_bytes()), *flags)
records = []
for variant in ("default", "compact"):
    directory = o.root/variant
    directory.mkdir()
    extra = [] if variant == "default" else ["-Cllvm-args=--tail-dup-placement=false"]
    print(variant, *extra)
    subprocess.run([*flags, *extra, "../../.."/src], cwd=directory, check=True)
    for name, va in [("subdep_contains", 0x469e170), ("search_tree", 0x35bf6c0),
                     ("binary_search_by", 0x4552d70)]:
        if variant != "default" and name != "subdep_contains":
            continue
        target, _ = o.body(va)
        sections = []
        for obj in sorted(directory.glob("subdeployers.subdeployers.*.rcgu.o")):
            for line in o.run("objdump", "-h", obj).splitlines():
                if name in line and ".text." in line:
                    row = line.split()
                    size, start = int(row[2], 16), int(row[5], 16)
                    sections.append((obj, row[1], obj.read_bytes()[start:start+size]))
        if name != "subdep_contains":
            sections = [s for s in sections if s[1] in callees]
        (obj, label, raw), = sections
        rel = o.run("objdump", "-r", obj)
        key = "RELOCATION RECORDS FOR ["+label+"]:"
        relocations = [line.split() for line in rel.split(key)[1].split("\n\n")[0].splitlines()[2:]] if key in rel else []
        filename = variant+"-"+name+".hex"
        (o.root/filename).write_text(raw.hex()+"\n", encoding="utf-8")
        equal = raw == target
        matching = sum(a == b for a,b in zip(raw,target)) if len(raw) == len(target) else None
        dependency = name != "subdep_contains"
        assert equal == dependency
        if dependency:
            assert not relocations
        else:
            assert len(raw) == (370 if variant == "default" else 354)
            assert len(relocations) == 3
            callees = {".text."+r[2].split("-")[0] for r in relocations if r[1] == "R_X86_64_PLT32"}
        row = dict(address=hex(va), label=label, compiler_hex=filename, variant=variant,
                   source_sha256=o.sha(src.read_bytes()), size=len(raw), raw_sha256=o.sha(raw),
                   target_sha256=o.sha(o.data), target_size=len(target), target_body_sha256=o.sha(target),
                   raw_equal=equal, raw_matching=matching, relocations=relocations,
                   attribution="rust-alloc" if dependency else "dex-registry")
        records.append(row)
        print(name, len(raw), len(target), matching, equal, relocations)
(o.root/"bodies.json").write_text(json.dumps(records, indent=2)+"\n", encoding="utf-8")
