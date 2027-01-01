"""Rewrite offline.log, the README table and MANIFEST.sha256 from the stored records: refresh.py BUILD_DIRECTORY"""
import hashlib
from pathlib import Path
import re
import subprocess
import sys

ITEM = Path("research/work-items/RE-002-node115-alloc-p03-entry-layouts")
build = sys.argv[1]
log = ["target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"]
for command in (["rustc", "+1.95.0", "--version"], ["python3", "-B", f"{ITEM}/rebuild.py", "--build", build],
                ["python3", "-B", f"{ITEM}/rebuild.py"], ["python3", "-B", f"{ITEM}/register.py"],
                ["python3", "-B", f"{ITEM}/summary.py"]):
    log.append("$ " + " ".join(command).replace(build, "BUILD"))
    log.append(subprocess.run(command, check=True, text=True, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL).stdout.rstrip())
(ITEM/"offline.log").write_text("\n".join(log)+"\n")
table = "\n".join(x for x in log[-1].split("\n"))
text = (ITEM/"README.md").read_text()
text = re.sub(r"<!-- table -->.*?<!-- /table -->", lambda _: f"<!-- table -->\n{table}\n<!-- /table -->", text, flags=re.S)
(ITEM/"README.md").write_text(text)
files = sorted(p for p in sorted(ITEM.rglob("*")) if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts)
(ITEM/"MANIFEST.sha256").write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(ITEM)}\n" for p in files))
