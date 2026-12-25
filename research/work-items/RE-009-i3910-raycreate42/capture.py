"""Capture independent Rust STT_FUNC, raw fields and unwind. No node input."""
import hashlib
import json
from pathlib import Path
import runpy
import sys

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, FIELDS

sources = Path("research/work-items")
chosen = {"shapes": {7, 9, 12, 16, 46, 47, 49, 51, 53, 55}, "enums": {43, 72}}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, error):
    if not ok:
        raise ValueError(error)


def collect(out, family):
    d = sources / ("RE-002-node115-elf-root-" + family)
    module = runpy.run_path(str(d / "replay.py"))
    models = module["extract"](out)
    print(family, len(models), "compiler models")
    result = dict(corpus_sha256=sha(module["image_of"](models)), objects=[], selected={})
    wanted = {i: models[i] for i in sorted(chosen[family])}
    symbols = {}
    for payload in ("small", "large"):
        subset = [(i, model) for i, model in enumerate(models) if model["payload"] == payload]
        for index, (i, model) in enumerate(subset):
            if i in wanted:
                symbols[i] = "root_" + (str(index) if family == "shapes" else model["type"])
    result["same_code"] = []
    for path in sorted(out.glob("*/objects/*.o")):
        obj = Object(path.read_bytes())
        group = path.parents[1].name
        result["objects"].append([group, path.name, sha(obj.data)])
        for names, section, offset, length in obj.functions():
            raw = obj.section(section)[offset:offset+length]
            for i, model in wanted.items():
                if group != model["payload"] or model["body"] != raw.hex():
                    continue
                if symbols[i] not in names:
                    result["same_code"].append([i, group, section, names])
                    continue
                check(offset == 0 and len(obj.section(section)) == length, names)
                rels = [[k, t, addend, obj.symbol(sym)]
                        for k, (t, sym, addend) in sorted(obj.relocations(section).items())]
                check([r[:3] for r in rels] ==
                      [[f["offset"], f["kind"], f["addend"]] for f in model["fields"]], names)
                frame = obj.frame(section, offset)
                check(frame and frame["range"] == length, names)
                fields = {k: frame[k].hex() if type(frame[k]) == bytes else frame[k] for k in FIELDS}
                result["selected"].setdefault(str(i), []).append(
                    dict(model=model, object=path.name, symbols=names, section=section,
                         relocations=rels, frame=fields))
    check({int(i) for i in result["selected"]} == set(wanted), "missing models")
    print(family, "selected", sorted(result["selected"]), result["corpus_sha256"])
    return result


if __name__ == "__main__":
    result = {k: collect(Path(sys.argv[1])/k, k) for k in chosen}
    Path(sys.argv[2]).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
