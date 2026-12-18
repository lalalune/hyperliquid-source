#!/usr/bin/env python3
"""Static checks for latest-checkpoint payload selection on node #115."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
EXPECTED = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(TARGET.read_bytes()).hexdigest() == EXPECTED


def run(*args: str) -> str:
    return subprocess.run(args, cwd=ROOT, check=True, text=True, capture_output=True).stdout


frames = run("readelf", "--debug-dump=frames", str(TARGET))
scans = {
    0x4468E30: (0x44699C0, 0x4468FF1, 0x44692A6, 0x44692F6, 0x4469308),
    0x59FFA30: (0x5A007BB, 0x59FFC1D, 0x59FFED6, 0x59FFF26, 0x59FFF38),
}
for start, (stop, numeric, global_marker, typed_path, typed_marker) in scans.items():
    fde = f"pc={start:016x}..{stop:016x}"
    assert fde in frames, f"missing exact FDE {fde}"
    body = run(
        "objdump", "-d", f"--start-address={start}", f"--stop-address={stop}", str(TARGET)
    )

    def instruction(address: int) -> str:
        matches = re.findall(rf"^\s*{address:x}:\s.*$", body, re.MULTILINE)
        assert len(matches) == 1, f"expected one instruction at {address:#x}"
        return matches[0]

    # Empty-suffix numeric path collection precedes only the two marker probes.
    assert "xor    %r8d,%r8d" in instruction(numeric - 3)
    assert "call" in instruction(numeric) and "# 64e1208 " in instruction(numeric)
    assert "call" in instruction(global_marker) and "# 64e0950 " in instruction(global_marker)
    assert "mov    $0x2,%esi" in instruction(typed_path - 5)
    assert "call   1696b90 " in instruction(typed_path)
    assert "call" in instruction(typed_marker) and "# 64e0950 " in instruction(typed_marker)
    assert body.count("# 64e0950 ") == 2, "unexpected extra regular-file probes"
    print(f"verified {fde}: numeric rows, global marker, typed marker; no payload gate")

source = (ROOT / "src/node115-db/src/db_home.rs").read_text()
assert "let selected = self.load_latest_checkpoint(None)?;" in source
assert "self.load_latest_checkpoint_where(|path| path.join(filename).is_file())" not in source
print("verified Rust selects the newest completed row before checking the payload")
