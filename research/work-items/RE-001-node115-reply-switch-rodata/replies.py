"""RE-001 #3929. Recover all three placements of the reply discriminant table."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def verify(results):
    prior = tables.ROOT / "research/work-items/RE-010-i3912-action-reply-converters"
    capture = json.loads((prior / "rust.json").read_bytes())
    desc = capture["sources"]["describe"]
    linked = bytes.fromhex(desc["body"])
    body = bytearray(linked)
    require(len(body) == 586 and len(desc["relocations"]) == 24, "original converter")
    last = 0
    for r in desc["relocations"]:
        i = r["offset"]
        require(last <= i <= 582 and r["width"] == 4 and r["kind"] in (2, 4, 9), "field")
        body[i:i+4] = bytes(4)
        last = i+4

    # Independently group the explicit tags in the three Rust match arms.
    models = prior.with_name("RE-015-node115-action-error-describe")
    arms = (models / "harness/msgs/src/lib.rs").read_text().splitlines()
    mapping = {}
    for line in arms:
        if "=>" not in line:
            continue
        lhs, rhs = line.split("=>")
        target = {"(e.to_string(), false),": 39, "(e.to_string(), flag),": 154,
                  '(format!("Unexpected error (code={})", e.code()), true),': 288}[rhs.strip()]
        for tag in map(int, re.findall(r"ErrorCode::V(\d+)", lhs)):
            require(tag not in mapping, "repeated tag")
            mapping[tag] = target
    require(set(mapping) == set(range(418)), "model coverage")
    expected = [mapping[i] for i in range(418)]
    require(expected == capture["layout"]["jumps"], "earlier linked jump offsets")

    windows = tables.bp.load_registry(tables.ROOT, "research/byte-windows.json")["windows"]
    code = {r["start"]: r for r in windows if r["target"] == "node115"}
    require(set(results) == {0x5f0510, 0x7d7b94, 0x9179b8}, "converter placements")
    for a, (row, data) in sorted(results.items()):
        f = int(row["consumer"], 16)
        require(re.fullmatch(r"_ZN4msgs8describe17h[0-9a-f]{16}E", row["symbol"]),
                "unexpected converter symbol")
        row["symbol"] = "msgs::describe"
        src = code[f]["source"]
        require(src["encoding"] == "hex" and src.get("offset", 0) == 0
                and bytes.fromhex((tables.ROOT / src["path"]).read_text())[:586] == linked
                and src["body_sha256"] == tables.digest(linked)
                and tables.digest(body) == row["input_sha256"], "compiler input")
        require(variants.offsets(row, data) == ([0], expected), "tag map")
        print(hex(a), hex(f), "418 tags", dict(sorted(Counter(expected).items())))
    variants.readers.check_siblings(results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["reply"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    verify(results)
    tables.register(results, args.register, family="reply-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
