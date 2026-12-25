"""After prediction only. Recompute ordinary Storage reference records straight from the Rust objects."""
from pathlib import Path
import json
import sys
import tempfile

sys.path.insert(0, "research/work-items/RE-009-i3910-storage-reference-check")
import verify
import refs


def capture(base, entries):
    target = refs.Target()
    rows = []
    for tag in ("parse", "time", "msg"):
        pc, expected = entries[tag]
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            objects = sorted((base/tag).glob("probe.probe.*-cgu.*.rcgu.o"))
            refs.require(len(objects) == 8, "eight probe codegen units")
            for path in objects:
                (Path(tmp)/path.name).symlink_to(path.resolve())
            row, = refs.windows(tmp, target, {pc}, None)
        verify.check(target, row)
        refs.require(bytes.fromhex(row["body"]) == expected, "different post-check placement")
        field, = row["fields"]
        refs.require((field["kind"], field["offset"], field["class"]) == (4, 11, "code"), "callee")
        row["harness"] = "twin35-"+tag
        rows.append(row)
        print(tag, verify.summary([row]), field["to"])
    return rows


if __name__ == "__main__":
    root = Path(sys.argv[1])
    rows = capture(root, {key: (x["start"], bytes.fromhex(x["placed"])) for key, x in
                          json.loads((root/"prediction.json").read_bytes())["roles"].items()})
    (root/"records.json").write_text(json.dumps(rows[:2], indent=2)+"\n")
    (root/"message-record.json").write_text(json.dumps(rows[2:], indent=2)+"\n")
