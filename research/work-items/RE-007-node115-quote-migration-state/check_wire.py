"""Independently decode the compact and named state records emitted by the Rust registry."""
import json
import subprocess
import tempfile
from pathlib import Path
try:
    import msgpack
except ImportError:
    from pip._vendor import msgpack

def fields(blob, mode):
    value = msgpack.unpackb(bytes.fromhex(blob), raw=False)
    if mode == "Map":
        assert list(value) == ["last_settlement_time", "deploy_time", "n_reserve_deployments_used", "disabled_state", "m"]
        return list(value.values())
    assert isinstance(value, list) and len(value) == 5
    return value

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    registry = json.dumps(str(Path("src/dex-registry").resolve()))
    (root / "Cargo.toml").write_text(
        '[package]\nname="observe-state"\nversion="0.1.0"\nedition="2021"\n'
        '[[bin]]\nname="observe"\npath="observe.rs"\n[dependencies]\ndex-registry={path=' + registry + '}\n'
    )
    (root / "observe.rs").write_bytes(Path(__file__).with_name("observe.rs").read_bytes())
    run = subprocess.run(["cargo", "run", "--offline", "--quiet", "--manifest-path", str(root / "Cargo.toml")],
                         capture_output=True, text=True, check=True)
seen = set()
snapshots = 0
for line in run.stdout.splitlines():
    tag, marker, mode, success, status, before, during, after = line.split()
    old = ("Na", "UserDisabled", "ValidatorDisabled", "m")[int(tag)]
    marked = bool(int(marker))
    before, after = fields(before, mode), fields(after, mode)
    assert before[2:] == [42, old, marked]
    assert after[:2] == before[:2]
    seen.add((tag, marker, mode, success))
    snapshots += 2
    if marked:
        assert during == "-" and status == "marked" and before == after
    else:
        assert fields(during, mode) == before[:3] + ["m", False]
        snapshots += 1
        assert after[2:] == [43, "m" if success == "1" else old, False]
        assert status == ("success" if success == "1" else "upstream")
assert len(seen) == 32 and snapshots == 80
print("80 MessagePack snapshots matched across 32 migration outcomes")
