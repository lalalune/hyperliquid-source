"""Compile the existing action join with cross-crate ThinLTO. Do not link or run it."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import unwind_compare_115 as uc


def clean(name):
    return re.sub(r"\.llvm\.\d+$", "", name.removeprefix(".text."))


def extract(obj, sec, offset, size):
    fields = []
    for at, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        if at < offset + size and at + 4 > offset:
            if kind not in (2, 4, 9) or at < offset or at + 4 > offset + size:
                raise ValueError("relocation crosses function extent")
            label, _, section, _, _ = obj.syms[sym]
            fields.append([at-offset, kind, add, clean(obj.text(label) or obj.section_name(section))])
    frame = obj.frame(sec, offset)
    return {"body": obj.body(sec, offset, size)[0].hex(), "fields": fields,
            "sites": json.loads(json.dumps(frame["sites"]))}


def compile_case(root, units):
    sys.path.insert(0, str(root / "research/work-items/RE-009-i3923-apply-block-pair-115"))
    import typed

    with tempfile.TemporaryDirectory(dir=root/"work") as tmp:
        cwd = Path(tmp)
        typed.write_sources(cwd, catchup=True)
        subprocess.run(["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2024",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-Crelocation-model=pie",
                        "-Awarnings", "--crate-type=cdylib", "-Csave-temps",
                        f"-Ccodegen-units={units}", "-Clto=thin", "-Clinker=true", "apply.rs"],
                       cwd=cwd, check=True)
        definitions = {}
        for path in sorted(cwd.glob("*.rcgu.o")):
            obj = uc.Object(path.read_bytes())
            for names, sec, offset, size in obj.functions():
                for name in names:
                    if "9zip_equal17h" in name or "3vec16in_place_collect" in name or "row_type" in name:
                        definitions.setdefault(clean(name), []).append((obj, sec, offset, size))

        def fetch(name):
            if name not in definitions:
                raise ValueError("missing function " + name)
            versions = [extract(*f) for f in definitions[name]]
            if not versions or any(x != versions[0] for x in versions):
                raise ValueError("ambiguous function " + name)
            return versions[0]

        join, = [n for n in definitions if "9zip_equal17h" in n]
        wrapper = fetch(join)
        name, = [s for _, k, _, s in wrapper["fields"] if k == 4 and "in_place_collect" in s]
        body = fetch(name)
        helpers = {s: fetch(s) for _, k, _, s in body["fields"] if k == 4 and s != "_Unwind_Resume"}
        return dict(join=wrapper, collector=body, helpers=helpers)
