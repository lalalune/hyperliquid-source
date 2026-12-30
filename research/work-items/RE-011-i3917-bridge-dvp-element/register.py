"""Pin this packet in research/byte-windows.json and add its window to the bridge shard (idempotent)."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = str(HERE.relative_to(ROOT))
LABEL = ("Bridge2 MessagePack dvp element writer: rmp-serde MaybeUnknownLengthCompound::serialize_element"
         "::<(NaiveDateTime, EthEventId)> (0x41abee0)")


def load(path):
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    for kw in (dict(separators=(",", ":")), dict(), dict(indent=2)):
        if json.dumps(data, **kw) + chr(10) == text:
            return data, kw
    raise SystemExit("unknown JSON format " + str(path))


def main():
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["functions"]["0x41abee0"]
    main_path = ROOT / "research/byte-windows.json"
    reg, kw = load(main_path)
    for name in ("body.bin", "records.json"):
        reg["evidence_sha256"][P + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    main_path.write_text(json.dumps(reg, **kw) + chr(10), encoding="utf-8")
    shard_path = ROOT / "research/byte-windows/fp-bridge.json"
    shard, kw = load(shard_path)
    shard["windows"] = [w for w in shard["windows"] if w["id"] != "node115-i3917-bridge-dvp-element-41abee0"]
    shard["windows"].append(dict(
        id="node115-i3917-bridge-dvp-element-41abee0", component="bridge", dependency="vendored-crates",
        target="node115", label=LABEL, start=rec["fde"]["start"], end=rec["fde"]["end"],
        target_body_sha256=rec["target_body_sha256"],
        source=dict(path=P + "/body.bin", encoding="binary", offset=0, length=rec["comparison"]["bytes"],
                    body_sha256=rec["source_body_sha256"]),
        source_kind=("Rust 1.95.0 ThinLTO build of rmp-serde 1.3.0, rmp 0.8.14, chrono 0.4.38 and primitive-types 0.12.2 "
                     "over a Bridge2 model (field dvp and EthEventId from the target; other field types are stand-ins)"),
        boundary_basis=("Complete .eh_frame FDE; %d rel32 fields masked, each checked to reach the same callee symbol, "
                        "GOT symbol or panic Location" % len(rec["relocations"])),
        evidence=P + "/records.json",
        relocations=dict(path=P + "/records.json", pointer=["functions", "0x41abee0", "relocations"])))
    shard_path.write_text(json.dumps(shard, **kw) + chr(10), encoding="utf-8")


if __name__ == "__main__":
    main()
