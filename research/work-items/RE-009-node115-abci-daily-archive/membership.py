"""Test the effect of literal quotes in a synthetic tree without using a shell."""
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import sys

# Read only the first line emitted by our offline archive fixture.
text = Path(sys.argv[1]).read_text().splitlines()[0]
if not text.startswith("joined "):
    raise ValueError("missing render")
words = shlex.split(text.removeprefix("joined "))
expected = ["tar", '--exclude="**/TAR_COMPLETE"', "-C", "db home's/checkpoint", "-cf",
            "/tmp/evm_state_checkpoints_7_7_3.tar", "7"]
if words != expected:
    raise ValueError("quote round trip")
# Keep output paths inside scratch. No token from the renderer is executed.
environment = dict(os.environ, LC_ALL="C")
environment.pop("TAR_OPTIONS", None)
version = subprocess.check_output(["tar", "--version"], text=True, env=environment).splitlines()[0]
if "GNU tar" not in version:
    raise ValueError("GNU tar fixture")
print(version)
with tempfile.TemporaryDirectory() as tmp:
    member = Path(tmp) / "source/7"
    member.mkdir(parents=True)
    for name in ["TAR_COMPLETE", "TAR_COMPLETE.bak", "payload"]:
        (member / name).write_text("sample\n")
    for option, marker in [('--exclude="**/TAR_COMPLETE"', True), ("--exclude=**/TAR_COMPLETE", False)]:
        subprocess.run(["tar", option, "-C", "source", "-cf", "fixture.tar", "7"],
                       env=environment, cwd=tmp, check=True)
        output = subprocess.check_output(["tar", "-tf", "fixture.tar"],
                                         text=True, cwd=tmp, env=environment)
        entries = sorted(output.splitlines())
        want = ["7/", "7/TAR_COMPLETE.bak", "7/payload"]
        if marker:
            want.insert(1, "7/TAR_COMPLETE")
        if entries != want:
            raise ValueError(f"{option} {entries}")
        print(option, entries)
