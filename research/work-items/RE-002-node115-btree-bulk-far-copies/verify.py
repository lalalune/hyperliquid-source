"""Rebuild the RE-001-foundation-map-loaders probe in work/, rerun census.py and compare with offline.log."""
import subprocess
import sys
import tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
work = ROOT / "work"
work.mkdir(exist_ok=True)
build = Path(tempfile.mkdtemp(prefix="bulk-far-copies.", dir=work))
subprocess.run(["bash", "research/work-items/RE-001-foundation-map-loaders/build.sh", str(build)], cwd=ROOT, check=True)
log = subprocess.run([sys.executable, "-B", str(PACKET / "census.py"), str(build)], cwd=ROOT, check=True,
                     capture_output=True).stdout
if log != (PACKET / "offline.log").read_bytes():
    raise SystemExit("census output differs from offline.log (build in %s)" % build)
assert sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")) == ['README.md', 'bodies.bin', 'census.json', 'census.py', 'offline.log', 'register.py', 'verify.py']
subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=PACKET, check=True)
print("ok: 2 windows, 7,078 B, census output equal to offline.log")
