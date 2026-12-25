"""Check the integrated reader and reconstruct the three earlier source views."""
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
READER = Path("src/node115-db/src/block_reader/block_contents")
INPUTS = "6e3eb976326f13cec5cb0488d5f58b1cc926c55f1a5642560088341e436e1489"


def packet(name):
    return HERE.with_name("RE-009-i3910-" + name)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def restore(root, patch):
    subprocess.run(["patch", "-p1", "-R", "-f", "-s", "--fuzz=0"], cwd=root,
                   input=patch.read_bytes(), check=True)


def replay(name, flag, view, receipt):
    d = packet(name)
    out = subprocess.check_output([sys.executable, "-B", str(d / "verify.py"), flag, str(view)],
                                  cwd=ROOT)
    check(out == (d / receipt).read_bytes(), "replay changed " + name)
    print("Replayed", name, sha256(out).hexdigest())


def verify(view):
    pins = (HERE / "INPUTS.sha256").read_bytes()
    check(sha256(pins).hexdigest() == INPUTS, "input ledger")
    check(INPUTS + "  pins.sha256" in (HERE / "linux.log").read_text(), "Linux staged hashes")
    rows = [line.split("  ", 1) for line in pins.decode().splitlines()]
    check(len({name for _, name in rows}) == len(rows) == 2445, "input set")
    for digest, name in rows:
        path = ROOT / name
        data = path.read_bytes()
        check(sha256(data).hexdigest() == digest, "source mismatch " + name)
        dest = view / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        # Only files restored by a patch need private copies.
        if path.name == "block_contents.rs" or READER in Path(name).parents:
            dest.write_bytes(data)
        else:
            dest.symlink_to(path)
    print("Verified 2445 staged production and fixture inputs")
    for log, want in (("focus", (4, 68)), ("full", (57, 238))):
        text = (HERE / (log + ".log")).read_text()
        passed = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored;", text, re.M)
        check("test result: FAILED" not in text and (len(passed), sum(map(int, passed))) == want,
              "incomplete test log " + log)
        print("Linux", log, *want)
    counts = []
    for suite in ("sstindex44", "sstvisibility44", "sstvisibility44/ties",
                  "sstvisibility44/limits", "ssthash45", "sstpartition45"):
        path = HERE.parent / ("RE-009-i3910-" + suite) / "lookups.txt"
        counts.append(sum(line.startswith("query ") for line in path.read_text().splitlines()))
    check(counts == [415, 707, 72, 72, 876, 656], "lookup vectors")
    print("Table-local queries", sum(counts), counts)
    restore(view, packet("ssthash45") / "properties.patch")
    replay("sstprops44", "--proposal", view, "offline.log")
    args = packet("arguments-link")
    restore(view, args / "table-reader.patch")
    restore(view, HERE / "directory.patch")
    restore(view, packet("legacy45") / "integration.patch")
    replay("sst44", "--source", view, "replay.log")
    restore(view, args / "codec-reader.patch")
    restore(view, packet("lzdict44") / "lz4.patch")
    replay("blocks41", "--proposal", view, "offline.log")


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        verify(Path(tmp))
