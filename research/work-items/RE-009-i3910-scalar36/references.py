"""Post-prediction analysis of the complete scalar compiler group."""
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import verify
import refs


def run(directory):
    starts = [0x1419900, 0x14199b0, 0x1419d40]
    target = refs.Target()
    with tempfile.TemporaryDirectory() as folder:
        files = sorted(directory.glob("snapshot_scalars-*.rcgu.o"))
        refs.require(files, "empty post-ThinLTO group")
        for path in files:
            (Path(folder)/path.name).symlink_to(path.resolve())
        result = [dict(row, harness="scalar36") for row in refs.windows(folder, target, starts, None)]
    result.sort(key=lambda r: int(r["start"], 16))
    refs.require([int(r["start"], 16) for r in result] == starts, "compiler extent")
    for row in result:
        verify.check(target, row)
        missing = [f for f in row["fields"] if f["class"] not in refs.SAME]
        print(row["start"], "remaining", [(f["offset"], f["class"]) for f in missing])
    print(verify.summary(result))
    return result


if __name__ == "__main__":
    rows = run(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(rows, indent=2, sort_keys=True)+"\n")
