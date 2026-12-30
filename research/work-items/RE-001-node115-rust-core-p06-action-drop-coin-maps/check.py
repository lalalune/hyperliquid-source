"""The Action destructor at 0x38f74f0: second users of three coin-keyed map destructors keep them calls."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
PACKETS = Path("research/work-items")
units2 = runpy.run_path(str(PACKETS / "RE-005-i3912-action-drop-units-2/check.py"))
collect, check, R = (units2[k] for k in ("collect", "check", "R"))
collect.__globals__.update(CASES={0x38f74f0: ("coin-maps", "Action", 4108)},
                           CONTROLS=("control-set-iter", "control-r"))


def register(doc):
    assert HERE.parent == PACKETS.resolve()
    R.REL = HERE.relative_to(R.ROOT).as_posix()
    R.PREFIX = "node115-rcp06-action-drop-coin-maps-"
    R.SHARD = R.ROOT / "research/byte-windows/rust-core-p06-action-drop-coin-maps.json"
    if not R.SHARD.exists():
        R.SHARD.write_text(json.dumps({"schema_version": 1, "windows": []}) + "\n", encoding="utf-8")
    print("registered", R.register(units2["image"], R.unpack(doc)))
    pins = json.loads((R.ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))["evidence_sha256"]
    for name in ("bodies.bin", "comparison.json"):
        pins[R.REL + "/" + name] = R.digest((HERE / name).read_bytes())
    units2["base"]["replace_windows"](R.ROOT, {}, pins)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", help="path prefix given to run.sh")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--register", action="store_true")
    args = ap.parse_args()
    meta, data = HERE / "comparison.json", HERE / "bodies.bin"
    if args.build:
        doc, blob = collect(args.build)
        if args.write:
            meta.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")
            data.write_bytes(blob)
        assert json.loads(meta.read_text(encoding="utf-8")) == doc and data.read_bytes() == blob
    doc = json.loads(meta.read_text(encoding="utf-8"))
    check(doc, data.read_bytes())
    if args.register:
        register(doc)
