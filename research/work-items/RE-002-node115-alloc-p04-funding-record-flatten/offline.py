"""Write the raw log behind every number in README.md: build, replay, test and a default-layout control.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-funding-record-flatten/offline.py DIR  (DIR: scratch build directory)
"""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = Path(sys.argv[1]).resolve()
NOISE = re.compile(r"^\s*(Compiling|warning|-->|\||=|\d+ \||help|Finished|\.\.\.)")


def run(*args, cwd=ROOT):
    print("$", *[str(a).replace(str(DIR), "DIR") for a in args])
    out = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    for line in (out.stdout+out.stderr).splitlines():
        if line.strip() and not NOISE.match(line):
            print(line.replace(str(ROOT)+"/", "").replace(str(DIR), "DIR"))
    print("exit", out.returncode)
    print()


rel = str(HERE.relative_to(ROOT))
run("rustc", "+1.95.0", "-V")
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_funding_record_flatten")

print("== control: Settlement with default Rust layout (repr(C) removed)")
copy = DIR/"default-layout"
shutil.rmtree(copy, ignore_errors=True)
shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
main = (copy/"src/main.rs").read_text()
(copy/"src/main.rs").write_text(main.replace(chr(35)+"[repr(C)]\n", ""))
spec = importlib.util.spec_from_file_location("flatten_packet", HERE/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
packet.HERE = copy
packet.compile_probe(copy/"t")
built = packet.functions(copy/"t")
target = packet.rows.insert.Target()
records = json.loads((HERE/"records.json").read_bytes())
for record in records["records"]:
    row = records["functions"][record["function"]]
    name = row["symbol"]
    code, relocations, table = packet.rows.describe(built[name])
    body = target.body(record["start"])
    masked = {i for r in relocations for i in range(r["offset"], r["offset"]+4)}
    differ = sum(1 for i, (a, b) in enumerate(zip(code, body)) if i not in masked and a != b)
    print(hex(record["start"]), row["kind"], "length", len(code), "node", len(body),
          "bytes differing outside relocations", differ)
shutil.rmtree(copy)
