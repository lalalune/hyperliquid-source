"""Follow the Error vtable in each block-hash collector. No new window credit."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
tools = runpy.run_path(str(here/"census.py"))
v, tx, q, check = (tools[k] for k in ("v", "tx", "q", "check"))
image = v.Image(v.TARGET.read_bytes())
doc = json.loads((here/"census.json").read_text())
check(doc["target_sha256"] == v.TARGET_SHA, "artifact")
print("RE-011 #3918 node #115", v.TARGET_SHA)
slots = {a:b for a,k,b in struct.iter_unpack("<QQq", tx["ELFFile"](tools["BytesIO"](
    image.data)).get_section_by_name(".rela.dyn").data()) if k == 8}


def build():
    with tempfile.TemporaryDirectory(dir="work") as out:
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Clto=thin", "-Copt-level=3",
                        "-Ccodegen-units=4", "-Coverflow-checks=y", "-Cllvm-args=-import-instr-limit=80",
                        "-Csave-temps", "--out-dir", out, here/"debug.rs"], check=True)
        matches = []
        for p in sorted(Path(out).glob("debug.debug.*.o")):
            obj = q.object_function(p.read_bytes(), "NtB5_5ErrorNtB5_5Debug3fmt")
            if obj:
                matches.append(obj)
        result, = matches
        return result


obj = build()
check(obj == build(), "debug build drift")
print(obj["hex"])
r, = obj["relocations"]
check((r["offset"], r["kind"], r["width"], r["addend"]) == (14,2,4,-4), "PC32")
check(bytes.fromhex(r["data"]) == b"Error", "Error name")
print("PC32 +14 width 4 addend -4 literal", r["data"])
for row in doc["records"]:
    (table, method), = [(int(a,16), m) for a, desc in row["descriptors"].items()
                        for m in desc if m.get("role") == "Debug3fmt"]
    check(method["offset"] == 24 and "NtB5_5ErrorNtB5_5Debug3fmt" in method["symbol"], "role")
    target = slots[table+24]
    check(hex(target) == method["target"], "dynamic target")
    result = tx["compare"](image, target, obj)
    print(hex(row["start"]), hex(table+24), hex(target), image.read(target,25).hex(),
          result["raw_equal_bytes"], "/ 25 raw", result["unmasked_unequal_offsets"],
          result["data_literals"])
    bad = dict(obj, relocations=[dict(r, data=b"error".hex())])
    check(q.compare(image,target,bad)["data_literals_unequal"] == 1, "case control")
print("Rejected lowercase literal in all three copies")
