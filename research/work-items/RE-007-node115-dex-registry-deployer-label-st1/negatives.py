"""Negative controls for RE-007-node115-dex-registry-deployer-label-st1: rebuild the harness with other
codegen-unit counts and report the compiled set_label lengths; none may be equal to 0x2c55890 outside relocations."""
import json, os, subprocess, sys, tempfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(PACKET)]
import verify as V
from objects import objects

t = V.Target()
rec = json.loads((PACKET / "records.json").read_text())["records"][0]
tb = t.read(rec["start"], rec["end"] - rec["start"])
for cgu in sys.argv[1:] or ["8", "16"]:
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_TARGET_DIR=tmp, RUSTFLAGS="-C save-temps", CARGO_PROFILE_RELEASE_CODEGEN_UNITS=cgu)
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path",
                        str(PACKET / "harness/Cargo.toml")], check=True, env=env, cwd=ROOT, capture_output=True)
        objs = sorted((Path(tmp) / "release/deps").glob("dexreg_deployer_label_st1-*.rcgu.o"))
        found = [(len(b), len(b) == len(tb) and V.masked(b, r) == V.masked(tb, r))
                 for n, v in objects(objs).items() if "set_label" in n for b, r in v]
        print(f"codegen-units={cgu}: set_label lengths {sorted(l for l, _ in found)} vs target {len(tb)}, equal={sum(q for _, q in found)}")
        if any(q for _, q in found):
            raise SystemExit("negative qualified")
