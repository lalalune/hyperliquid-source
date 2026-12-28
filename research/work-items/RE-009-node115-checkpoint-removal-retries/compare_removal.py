"""Keep the native removal rebuild including its length mismatch."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-rocksdb-checkpoint-properties"))
from verify_properties import SHA256, at, caption, load_image, objects, require, sha


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    exports, live, _ = objects(args.directory)
    root, = {source for name, source in exports.items()
             if name in live and "node115_rocksdb_checkpoint6create17" in name}
    obj, section = root
    label, = [ref[0] for off, kind, add, ref in obj.edges(section)
              if (off, kind, add) == (147, 4, -4) and "remove_stale17" in ref[0]]
    owner, sec = exports[label]
    name, source, rels = owner.functions[sec]
    image = load_image()
    start, end = image.exact_fde(0x1561530)
    target = at(image, start, end-start)
    require(len(source) == 1091 and len(target) == 1080, "revisit comparison")
    refs = [dict(offset=off, kind=kind, addend=add, symbol=caption(ref[0]))
            for off, kind, add, ref in owner.edges(sec)]
    require([(r["offset"], r["kind"], r["addend"]) for r in refs] == list(rels), "relocations")
    require(sum("remove_dir_all_modern" in r["symbol"] and r["kind"] == 4 for r in refs) == 4,
            "short-path calls")
    report = dict(target_sha256=SHA256, start=start, end=end, target_hex=target.hex(),
                  source=caption(name), rebuilt_hex=source.hex(), rebuilt_sha256=sha(source),
                  relocations=refs, matched=False)
    file = HERE / "comparison.json"
    if args.write:
        file.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8")
    require(json.loads(file.read_text(encoding="utf-8")) == report, "comparison")
    print(hex(start), len(source), "rebuilt bytes,", len(target), "target bytes, excluded")


if __name__ == "__main__":
    main()
