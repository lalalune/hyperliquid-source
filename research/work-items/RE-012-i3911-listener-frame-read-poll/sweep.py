"""Rebuild the listener candidate at selected net-utils codegen-unit counts."""
import json
import pathlib
import re
import subprocess
import sys

import check

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]


def main():
    write = "--write" in sys.argv
    args = [arg for arg in sys.argv[2:] if arg != "--write"]
    units = [int(arg) for arg in args] if args else list(range(1, 25))
    target = pathlib.Path(sys.argv[1]).resolve()
    manifest = HERE / "Cargo.toml"
    original = manifest.read_text()
    results = []
    logs = target / "sweep-logs"
    logs.mkdir(parents=True, exist_ok=True)
    try:
        for count in units:
            text, replacements = re.subn(
                r"(\[profile\.release\.package\.net-utils\]\ncodegen-units = )\d+",
                r"\g<1>" + str(count), original,
            )
            if replacements != 1:
                raise SystemExit("net-utils codegen-unit profile not found")
            manifest.write_text(text)
            with (logs / f"cgu{count}.log").open("w") as log:
                subprocess.run(
                    ["sh", str(HERE / "build.sh"), str(target)],
                    cwd=REPO, stdout=log, stderr=subprocess.STDOUT, check=True,
                )
            result = check.compare(target, "listener")
            result["codegen_units"] = count
            results.append(result)
            print(json.dumps(result, sort_keys=True), flush=True)
    finally:
        manifest.write_text(original)
    results.sort(key=lambda item: item["codegen_units"])
    if write:
        (HERE / "sweep.json").write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
