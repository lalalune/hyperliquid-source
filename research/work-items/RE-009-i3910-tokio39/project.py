"""Project only compiler information, with no access to the captured executable."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
WAVE = ITEMS / "RE-002-node115-deps-wave-tasks"
OLD_CANCEL = ITEMS / "RE-002-node115-part-vendored-crates-13-tokio-cancel-task"
OLD_POLL = ITEMS / "RE-009-node115-archive-poll-drop"
START = dict(join=0x2b1cbc0, complete=0x2b39490, cancel=0x2b31de0, poll=0x2ded1b0)
LENGTH = dict(zip(START, (674, 900, 547, 904), strict=True))


def check(ok, what):
    u.require(bool(ok), what)


def sha(data):
    return sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def encode(value):
    return (json.dumps(value, sort_keys=True, indent=2)+"\n").encode()


def raw(obj):
    return bytes.fromhex(obj["raw"])


def only(rows, msg):
    values = list(rows)
    check(len(values) == 1, f"{msg} has {len(values)} candidates")
    return values[0]


def sections(folder, glob):
    for f in sorted(folder.glob(glob)):
        yield u.Object(f.read_bytes()), f.name


def capture(obj, filename, names, j, x, length):
    check(x == 0 and length == len(obj.section(j)), "complete STT_FUNC")
    fields = []
    for off, (kind, ref, add) in sorted(obj.relocations(j).items()):
        check(kind in (2, 4, 9, 22, 23) and add in ((0, 8) if kind == 23 else (-4,)) and
              not any(obj.section(j)[off:off+4]), "compiler relocation")
        fields.append([off, kind, add, obj.symbol(ref)])
    frame = obj.frame(j, x)
    check(frame["range"] == length, "object FDE range")
    unwind = {k: list(v) if isinstance(v, tuple) else v.hex() if isinstance(v, bytes) else v
              for k, v in frame.items() if k in u.FIELDS}
    return dict(unit=filename, unit_sha256=sha(obj.data), section=j, symbols=names, fields=fields,
                raw=obj.section(j).hex(), unwind=unwind)


def field(fn, off):
    return only((name for pos, _, _, name in fn["fields"] if off == pos), "compiler field")


def task_data(folder, functions):
    want = {s for f in functions.values() for _, k, _, s in f["fields"] if k == 2 and s.startswith("anon.")}
    result = {}
    for obj, filename in sections(folder, "tasks.tokio-*.rcgu.o"):
        for i, (_, ty, j, off, size) in enumerate(obj.syms):
            if not j or obj.symbol(i) not in want:
                continue
            symbol = obj.symbol(i)
            data = obj.section(j)[off:off+size]
            item = dict(unit=filename, unit_sha256=sha(obj.data), section=j, offset=off, raw=data.hex())
            if obj.relocations(j):
                check(off == 0 and size == 24 and list(obj.relocations(j)) == [0], "Location")
                kind, ref, add = obj.relocations(j)[0]
                check(kind == 1, "path pointer")
                _, _, sec, at, _ = obj.syms[ref]
                length, line, col = struct.unpack_from("<QII", data, 8)
                path = obj.section(sec)[at+add:at+add+length].decode()
                check("tokio-1.53.1/src/runtime/task/" in path, "runtime path")
                item.update(path=path, line=line, column=col)
            check(symbol not in result, "single object definition")
            result[symbol] = item
    check(set(result) == want and len(want) == 16, "compiler literals and Locations")
    return result


def tasks(folder):
    rows = load(WAVE/"census.json")["records"]
    # Use two historical compiler hashes to select the generic shapes. The
    # fresh build supplies every actual field, symbol, frame and data record.
    requested = {key: rows[idx]["source_body_sha256"] for key, idx in (("join", 33), ("complete", 117))}
    obj, filename = only(sections(folder, "tasks.deps_tasks-*.rcgu.o"), "task library")
    hits = {"join": {}, "complete": {}}
    for names, j, x, n in obj.functions():
        if n not in (674, 900):
            continue
        role = "join" if n == 674 else "complete"
        if sha(obj.section(j)) != requested[role]:
            continue
        f = capture(obj, filename, names, j, x, n)
        check(("drop_join_handle_slow" if n == 674 else "8complete") in names[0], "Tokio specialization")
        key = tuple(field(f, i) for i in ((201, 365) if n == 674 else (350, 455)))
        check("core..Stage" in key[0] and "core..Cell" in key[1] and key not in hits[role],
              "paired Stage and Cell")
        hits[role][key] = f
    pairs = sorted(hits["join"])
    check(len(pairs) == 4 and pairs == sorted(hits["complete"]), "four agreeing drop/complete pairs")
    selected = {k: v[pairs[0]] for k, v in hits.items()}
    alternatives = []
    for key in pairs:
        entry = dict(stage=key[0], cell=key[1])
        for k, reference in selected.items():
            f = hits[k][key]
            check(f["raw"] == reference["raw"] and f["unwind"] == reference["unwind"] and
                  [v[:3] for v in f["fields"]] == [v[:3] for v in reference["fields"]],
                  "identical generic section and frame")
            entry[k] = dict(section=f["section"], symbol=f["symbols"][0])
        alternatives.append(entry)
    return dict(functions=selected, pairs=alternatives, descriptors=task_data(folder, selected))


def if_main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: project.py TASK_OBJECT_FOLDER")
    result = tasks(Path(sys.argv[1]))
    sys.stdout.buffer.write(encode(result))


if __name__ == "__main__":
    if_main()
