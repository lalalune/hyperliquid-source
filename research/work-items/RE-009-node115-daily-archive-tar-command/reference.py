#!/usr/bin/env python3
"""Run GNU or BSD tar on synthetic numeric checkpoint directories only."""
import pathlib
import shlex
import subprocess
import sys
import tempfile

tar = sys.argv[1]
print(subprocess.check_output([tar, "--version"], text=True).splitlines()[0])
with tempfile.TemporaryDirectory(prefix="hl115-tar-") as t:
    base = pathlib.Path(t)
    checkpoints = base / "db_home" / "checkpoint"
    for h in ["7", "42"]:
        d = checkpoints / h
        d.mkdir(parents=True)
        (d / "TAR_COMPLETE").write_bytes(b"marker")
        (d / "TAR_COMPLETE.backup").write_bytes(b"not a marker")
        (d / "ordinary").write_bytes(b"payload")
    # Shell tokenization only; no shell process runs. Paths in this token fixture
    # do not require quoting. This tests the archive writer, not the native shell.
    literal = 'tar --exclude="**/TAR_COMPLETE" -C ' + str(checkpoints)
    literal += ' -cf ' + str(base / "reference.tar") + ' 42 7'
    reference = shlex.split(literal)
    corrected = ["tar", "--exclude=**/TAR_COMPLETE", "-C", str(checkpoints),
                 "-cf", str(base / "corrected.tar"), "42", "7"]
    assert reference[:5] == corrected[:5] and reference[6:] == corrected[6:]
    controls = {
        "reference": reference,
        "corrected": corrected,
        "old": ["tar", "-C", str(checkpoints), "-cf", str(base / "old.tar"), "42"],
        "literal-quotes": ["tar", '--exclude="**/TAR_COMPLETE"', "-C", str(checkpoints),
                           "-cf", str(base / "literal-quotes.tar"), "42", "7"],
    }
    manifests = {}
    for label, args in controls.items():
        subprocess.run([tar, *args[1:]], check=True)
        rows = subprocess.check_output([tar, "-tf", str(base / (label + ".tar"))],
                                       text=True).splitlines()
        manifests[label] = rows
        print(f"{label}: {rows}")
    assert manifests["reference"] == manifests["corrected"]
    assert [r for r in manifests["corrected"] if r.endswith("/")] == ["42/", "7/"]
    assert sorted(manifests["corrected"]) == [
        "42/", "42/TAR_COMPLETE.backup", "42/ordinary",
        "7/", "7/TAR_COMPLETE.backup", "7/ordinary"]
    assert "42/TAR_COMPLETE" in manifests["old"]
    assert "7/ordinary" not in manifests["old"]
    assert "42/TAR_COMPLETE" in manifests["literal-quotes"]
