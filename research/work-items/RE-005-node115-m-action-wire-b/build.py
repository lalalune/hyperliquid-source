import json
import re
import shutil
import subprocess
from pathlib import Path

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
work = Path("work/m-action-wire-b")
work.mkdir(parents=True, exist_ok=True)
inputs = packet.parent / "RE-010-i3912-action-wire-remaining-relocations/inputs.json"
labels = {}
for row in json.loads(inputs.read_bytes())["candidate_windows"]:
    m = re.search(r"Visitor::expecting ?\((.+)\) \(0x", row["label"])
    if m and row["end"] - row["start"] == 25:
        labels[row["start"]] = m[1]
names = sorted(set(labels.values()))


def build():
    crate = packet.parent / "RE-006-i3915-orderbook-expected-vtables/crate"
    shutil.copyfile(crate / "Cargo.lock", work / "Cargo.lock")
    shutil.copyfile(crate / "Cargo.toml", work / "Cargo.toml")
    (work / "src").mkdir(exist_ok=True)
    shutil.copyfile(packet / "probe.rs", work / "src/main.rs")
    rows = [f"Wire{i:03} => {json.dumps(name)}" for i, name in enumerate(names)]
    (work / "src/names.rs").write_text("probes! {\n" + ",\n".join(rows) + "\n}\n", encoding="utf-8")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "-j2", "--manifest-path", str(work / "Cargo.toml"),
                    "--target-dir", str(work / "target")], check=True)
    return work / "target/release/ob_expected_vtables"


if __name__ == "__main__":
    print(len(labels), len(names), build())
