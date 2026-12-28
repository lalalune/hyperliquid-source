"""Offline regression checks for the signer lookup packet."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def test_rebuild():
    subprocess.run([sys.executable, HERE / "verify.py", "--rebuild"], check=True)


def test_registry():
    shard = HERE.parents[2] / "research/byte-windows/fp-staking.json"
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["record"]
    [window] = [w for w in json.loads(shard.read_text(encoding="utf-8"))["windows"] if w["start"] == rec["start"]]
    assert window["end"] == rec["end"]
    assert window["target_body_sha256"] == rec["target_body_sha256"]
    assert window["source"]["body_sha256"] == rec["source_body_sha256"]
    assert window["relocations"]["pointer"] == ["record", "relocations"]


def test_rust(tmp_path):
    exe = tmp_path / "lookup"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test",
                    HERE / "lookup.rs", "-o", exe], check=True)
    subprocess.run([exe, "--test-threads=1"], check=True)
