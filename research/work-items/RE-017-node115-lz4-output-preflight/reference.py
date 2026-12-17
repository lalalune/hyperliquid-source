#!/usr/bin/env python3
"""Test native local LZ4 staging decision with host LZ4 on synthetic files only."""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

LZ4 = sys.argv[1] if len(sys.argv) > 1 else "lz4"
print(subprocess.check_output([LZ4, "--version"], text=True).strip())

def compress(source, output):
    return subprocess.run([LZ4, "-q", "-9", str(source), str(output)],
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def stage(source):
    if source.name.endswith(".lz4"):
        return None, ["suffix rejection"]
    output = source.with_name(source.name + ".lz4")
    events = []
    if output.is_file():
        events.append("remove existing regular output")
        try:
            output.unlink()
        except OSError:
            return None, events + ["unlink failed"]
    events.append("run lz4")
    if compress(source, output).returncode != 0:
        return None, events + ["compression failed"]
    return output, events + ["return output path"]


with TemporaryDirectory(prefix="hl115-zip-office-") as tmp:
    root = Path(tmp)
    source = root / "local checkpoint.rmp"
    output = root / "local checkpoint.rmp.lz4"
    payload = b"synthetic MessagePack content" * 5000
    source.write_bytes(payload)
    output.write_bytes(b"stale output")
    stale = compress(source, output)
    assert stale.returncode != 0
    diagnostic = stale.stderr.decode(errors="replace").replace(str(root), "<tmp>").strip()
    print(f"Without preparation, lz4 exited {stale.returncode}: {diagnostic}")
    assert output.read_bytes() == b"stale output"
    archive, outcome = stage(source)
    assert archive == output
    assert outcome == ["remove existing regular output", "run lz4", "return output path"]
    result = subprocess.check_output([LZ4, "-dq", "-c", str(archive)])
    assert result == payload and source.read_bytes() == payload
    print("With overwrite preparation:", outcome, len(result), "bytes round-trip")
    output.unlink()
    output.mkdir()
    result, outcome = stage(source)
    assert result is None and output.is_dir()
    assert outcome == ["run lz4", "compression failed"]
    print("Directory is not removed:", outcome)
    result, outcome = stage(output)
    assert result is None and output.is_dir()
    assert outcome == ["suffix rejection"]
    print("Already compressed suffix:", outcome)
    output.rmdir()
    output.write_bytes(b"stale output")
    root.chmod(0o500)
    try:
        result, outcome = stage(source)
        assert result is None and output.read_bytes() == b"stale output"
        assert outcome == ["remove existing regular output", "unlink failed"]
        print("Failed unlink suppresses process:", outcome)
    finally:
        root.chmod(0o700)
