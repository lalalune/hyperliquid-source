"""Read compiler frames of the two quorum serializers from the retained probe."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib

from ledger import HERE, ITEMS, ROOT, require, uc
from orders import recover_object

PACKET = "RE-001-i3906-line-serializer-targets"


def build(folder, out):
    sys.path.insert(0, str(folder))
    import compiler
    import program

    probe = compiler.q.stream.prepare(out)
    # Replace registry entries only with the same versions in the repository.
    lock = tomllib.loads((probe / "Cargo.lock").read_text())
    with (probe / "Cargo.toml").open("a") as manifest:
        for pkg in lock["package"]:
            if "source" not in pkg:
                continue
            name = pkg["name"]
            path, = (ROOT / "src").glob(f"*/vendor/{name}-{pkg['version']}")
            manifest.write(f'\n{name} = {{ path = "{path}" }}\n')
    subprocess.run(["cargo", "+1.95.0", "generate-lockfile", "--offline"], cwd=probe, check=True)
    compiler.integer_calls(probe)
    compiler.prepare(probe)
    libs = compiler.libraries(out, probe, "private")
    return program.link(probe, libs, out / "retained")


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    folder = ITEMS / PACKET
    doc = json.loads((folder / "records.json").read_bytes())
    require(doc["sha256"] == uc.SHA256, "line target")
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        live = build(folder, Path(tmp))
        for va in (0x28B5950, 0x537D7B0):
            source, = [r for r in doc["records"] if r["start"] == va]
            records.append(recover_object(folder, va, target, live, source))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "lines.json").read_text(), "quorum line replay")


if __name__ == "__main__":
    main()
