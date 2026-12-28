"""Compare rebuilt functions of the harnesses in plan.json with the uncompared #115 functions listed there.

Without arguments: replay records.json and bodies.bin against the target, with negative controls.
--rebuild DIR: compile the harnesses named in plan.json below DIR (new or empty) and search again.
--plain: with --rebuild, apply the control edits of plan.json (control_edit) and only report sizes and matches.
--write: with --rebuild, store records.json and bodies.bin. Always rewrites the registry shard from them.
--shard: rewrite the registry shard from the stored records.json (after a label change in plan.json).
"""
import argparse
import collections
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
_spec = importlib.util.spec_from_file_location(
    "action_serializers", ROOT / "research/work-items/RE-010-alt-action-serializers/rebuild.py")
S = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S)
require, digest = S.require, S.digest


def copy_harness(source, target):
    """Copy a harness and make its outside path dependencies absolute, so that it builds elsewhere."""
    shutil.copytree(source, target)
    for manifest in target.rglob("Cargo.toml"):
        original = source / manifest.relative_to(target).parent

        def absolute(match):
            path = Path(os.path.normpath(original / match.group(1)))
            return match.group(0) if source in path.parents else "path = \"%s\"" % path
        manifest.write_text(re.sub(r"path = \"(\.\./[^\"]*)\"", absolute, manifest.read_text(encoding="utf-8")), encoding="utf-8")


def compile_one(packet, build, directory):
    work, target = directory / build["name"], directory / (build["name"] + "-target")
    copy_harness(ROOT / build["harness"], work)
    for path, old, new in build.get("edit", []):
        text = (work / path).read_text(encoding="utf-8")
        require(text.count(old) == 1, "control edit %s" % path)
        (work / path).write_text(text.replace(old, new), encoding="utf-8")
    for path, text in build.get("append", {}).items():
        (work / path).parent.mkdir(parents=True, exist_ok=True)
        with open(work / path, "a") as out:
            out.write((packet / text).read_text(encoding="utf-8"))
    if build.get("main_call"):
        main_rs = work / build.get("main", "b/src/main.rs")
        text = main_rs.read_text(encoding="utf-8")
        end = text.rindex("}")
        main_rs.write_text(text[:end] + "    " + build["main_call"] + "\n" + text[end:], encoding="utf-8")
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS=" ".join(["-C save-temps"] + build.get("rustflags", [])),
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(build["units"]))
    triple = build.get("target")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline"] + (["--target", triple] if triple else []),
                   cwd=work, env=env, check=True, stderr=subprocess.DEVNULL)
    functions, shared = {}, {}
    for path in sorted((target / (triple or "") / "release/deps").glob("*.o")):
        if path.name.startswith(tuple(build["objects"])) and path.read_bytes()[:4] == b"\x7fELF":
            found, data = S.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                functions.setdefault((name, body), (name, body, fields))
    shutil.rmtree(target)
    sizes = collections.defaultdict(set)
    for name, body, _ in functions.values():
        sizes[name].add(len(body))
    resolve = lambda f, w: shared.get(w[1], w) if w[0] == "symbol" and f["kind"] == S.PC32 else w
    return [(name, body, [(f, resolve(f, w)) for f, w in fields], sizes) for name, body, fields in functions.values()]


def callees(image, start, fields, sizes):
    """Direct calls into code the harness compiled: the target callee must be a function of the same size."""
    good, bad = 0, []
    for field, what in fields:
        if what[0] == "symbol" and field["kind"] == S.PLT32 and sizes.get(what[1]):
            address = image.operand(start, field["offset"])
            size = image.ends.get(address, address) - address
            if size in sizes[what[1]]:
                good += 1
            else:
                bad.append(dict(offset=field["offset"], symbol=S.short(what[1]),
                                compiled=sorted(sizes[what[1]]), target=size))
    return good, bad


def equal_outside(body, target, fields):
    masked = {f["offset"] + i for f, _ in fields for i in range(4)}
    return len(body) == len(target) and all(a == b or i in masked for i, (a, b) in enumerate(zip(body, target)))


def narrow(image, start, field, what):
    """A constant read from a merged constant section: compare the 16 bytes a vector load reads.

    The object file keeps the constants of its unit together in one mergeable section, so the bytes after the
    first 16 belong to other constants and need not follow in the linked node. Strings keep their full length."""
    if what[0] != "bytes" or len(what[1]) <= 32 or S.refers(image, start, field["offset"], what) is not False:
        return what
    return ("bytes", what[1][:32])


EXPECT = {}  # target start -> a type name that a symbol callee of the chosen instance must contain (plan expect_type)


def search(image, functions, starts):
    by_size = collections.defaultdict(list)
    for start in starts:
        by_size[image.ends[start] - start].append(start)
    found = {}
    for build, (name, body, fields, sizes) in functions:
        if any(f["kind"] not in (2, 4, 9, 41, 42) for f, _ in fields):
            continue
        for start in by_size.get(len(body), []):
            if not equal_outside(body, image.body(start), fields):
                continue
            fields = [(f, narrow(image, start, f, w)) for f, w in fields]
            if any(S.refers(image, start, f["offset"], w) is False for f, w in fields):
                continue
            good, bad = callees(image, start, fields, sizes)
            want = EXPECT.get(start)
            wrong = 0 if not want or any(w[0] == "symbol" and want in w[1] for _, w in fields) else 1
            rank = (wrong, len(bad), -good, build, S.short(name), body)
            if start not in found or rank < found[start][0]:
                found[start] = rank, name, body, fields, good, bad, build
    return found


def type_name(symbol, fields):
    """The harness type whose derived visitor the function is or calls, taken from the symbols."""
    for text in [symbol] + [w[1] for _, w in fields if w[0] == "symbol"]:
        match = re.search(r"(?:Deserialize|Serialize)\$u20\$for\$u20\$(.+?)\$GT\$", text)
        if match:
            return re.sub(r"\$LT\$.*", "", match.group(1)).split("..")[-1]
    return None


def make_records(image, found):
    records, data, offsets = [], b"", {}
    for start, (_, name, body, fields, good, bad, build) in sorted(found.items()):
        if body not in offsets:
            offsets[body] = len(data)
            data += body
        refers = [[w[0], S.short(w[1]) if w[0] == "symbol" else w[1]] for _, w in fields]
        records.append(dict(start=start, end=start + len(body), symbol=S.short(name), build=build,
                            type=type_name(name, fields), source_offset=offsets[body],
                            source_body_sha256=digest(body), callee_sizes_equal=good, callee_sizes_differ=bad,
                            relocations=[f for f, _ in fields], refers=refers))
    return records, data


def check(image, record, data):
    start, size = record["start"], record["end"] - record["start"]
    require(image.ends.get(start) == record["end"], "not a whole function")
    body = data[record["source_offset"]:record["source_offset"] + size]
    require(digest(body) == record["source_body_sha256"], "stored body")
    require(len(record["relocations"]) == len(record["refers"]), "referents")
    fields, target, checked = list(zip(record["relocations"], record["refers"])), image.body(start), 0
    require(equal_outside(body, target, fields), "bytes differ outside relocations")
    for field, what in fields:
        result = S.refers(image, start, field["offset"], what)
        require(result is not False, "operand refers to something else")
        checked += result is True
    return size, sum(a == b for a, b in zip(body, target)), checked, len(fields) - checked


def controls(image, records, data):
    """Four damaged inputs that check() must refuse."""
    first = records[0]
    at, size = first["source_offset"], first["end"] - first["start"]
    masked = {f["offset"] + i for f in first["relocations"] for i in range(4)}
    flipped = bytearray(data)
    flipped[at + next(i for i in range(size) if i not in masked)] ^= 1
    rehashed = dict(first, source_body_sha256=digest(bytes(flipped[at:at + size])))
    trials = [(first, bytes(flipped)), (rehashed, bytes(flipped)), (dict(first, end=first["end"] - 1), data)]
    with_literal = [r for r in records if any(w[0] in ("bytes", "table") for w in r["refers"])]
    if with_literal:  # a record with a rodata constant or jump table: damage that operand
        literal = json.loads(json.dumps(with_literal[0]))
        what = next(w for w in literal["refers"] if w[0] in ("bytes", "table"))
        what[1] = ("%02x" % (int(what[1][:2], 16) ^ 1)) + what[1][2:] if what[0] == "bytes" else [what[1][0] + 1] + what[1][1:]
        trials.append((literal, data))
    rejected = 0
    for record, bodies in trials:
        try:
            check(image, record, bodies)
        except Exception:
            rejected += 1
    require(rejected == len(trials), "a negative control passed")
    return rejected


def replay(packet, image):
    stored, data = json.loads((packet / "records.json").read_text(encoding="utf-8")), (packet / "bodies.bin").read_bytes()
    require(stored["target_sha256"] == S.SHA, "target digest")
    records = stored["records"]
    rows = [check(image, r, data) for r in records]
    size, raw, checked, recorded = [sum(r[i] for r in rows) for i in range(4)]
    print("%d functions, %d bytes, %d raw-equal, from %d compiled bodies"
          % (len(rows), size, raw, len({r["source_offset"] for r in records})))
    print("operands: %d constants and jump tables equal, %d recorded only" % (checked, recorded))
    print("callee sizes: %d equal, %d different" % (sum(r["callee_sizes_equal"] for r in records),
                                                  sum(len(r["callee_sizes_differ"]) for r in records)))
    rejected = controls(image, records, data)
    print("negative controls rejected: %d/%d" % (rejected, rejected))


def registry_format(text):
    """json.dumps arguments that reproduce the registry file as it is stored."""
    for options in (dict(indent=2), dict(indent=1), dict(separators=(",", ":")), dict()):
        for ascii_only in (True, False):
            if json.dumps(json.loads(text), ensure_ascii=ascii_only, **options) == text.rstrip("\n"):
                return dict(options, ensure_ascii=ascii_only)
    raise RuntimeError("unknown registry format")


def demangle(symbol):
    """Legacy Rust mangling without the hash: _ZN4idna5uts46...E to idna::uts46::...."""
    parts, at = [], 3
    while at < len(symbol) and symbol[at].isdigit():
        digits = re.match(r"\d+", symbol[at:]).group(0)
        at += len(digits)
        parts.append(symbol[at:at + int(digits)])
        at += int(digits)
    text = "::".join(parts)
    for old, new in (("$LT$", "<"), ("$GT$", ">"), ("$u20$", " "), ("$C$", ","), ("$RF$", "&"), ("..", "::")):
        text = text.replace(old, new)
    return text


def write_shard(packet, plan, image, records):
    rel, seen, windows = packet.relative_to(ROOT).as_posix(), set(), []
    for index, r in enumerate(records):
        rule = next(x for x in plan["ownership"] if re.search(x["symbol"], r["symbol"]))
        label = rule["label"].format(type=r["type"], name=demangle(r["symbol"]))
        if "unnamed" in rule and (r["callee_sizes_differ"] or not r["type"]):
            label = rule["unnamed"]
        if r["callee_sizes_differ"]:
            label += " [callee size differs at %s]" % ", ".join("+%#x" % b["offset"] for b in r["callee_sizes_differ"])
        again = r["source_offset"] in seen
        seen.add(r["source_offset"])
        owner = {k: rule[k] for k in ("component", "dependency") if k in rule}
        if "components" in rule:
            owner["component"] = json.loads((ROOT / rule["components"]).read_text(encoding="utf-8"))[r["type"]]
        windows.append(dict(
            id="%s-%x" % (plan["id"], r["start"]), label="%s (%#x)" % (label, r["start"]), **owner, target="node115",
            start=r["start"], end=r["end"], target_body_sha256=digest(image.body(r["start"])),
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind=rule["source_kind"] + (
                " (reused for an additional target copy of the same compiled body)" if again else ""),
            boundary_basis="Complete #115 .text FDE; its constants and jump tables agree",
            evidence=rel + "/records.json",
            relocations=dict(path=rel + "/records.json", pointer=["records", index, "relocations"])))
    (ROOT / plan["shard"]).write_text(json.dumps(dict(schema_version=1, windows=windows), indent=1) + "\n", encoding="utf-8")
    path = ROOT / "research/byte-windows.json"
    text = path.read_text(encoding="utf-8")
    registry = json.loads(text)
    if plan["shard"] not in registry["shards"]:
        registry["shards"].append(plan["shard"])
    for name in (rel + "/bodies.bin", rel + "/records.json"):
        registry["evidence_sha256"][name] = digest((ROOT / name).read_bytes())
    path.write_text(json.dumps(registry, **registry_format(text)) + "\n" * text.endswith("\n"), encoding="utf-8")


def main(packet):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--plain", action="store_true")
    parser.add_argument("--shard", action="store_true")
    arguments = parser.parse_args()
    image, plan = S.Image(S.NODE.read_bytes()), json.loads((packet / "plan.json").read_text(encoding="utf-8"))
    if arguments.rebuild:
        directory = arguments.rebuild.resolve()
        require(not directory.exists() or not any(directory.iterdir()), "the build directory must be new or empty")
        directory.mkdir(parents=True, exist_ok=True)
        if arguments.plain:
            plan["builds"] = [dict(b, edit=plan["control_edit"], append={}) for b in plan["builds"]]
        EXPECT.update({int(k, 16): v for k, v in plan.get("expect_type", {}).items()})
        functions = [(b["name"], f) for b in plan["builds"] for f in compile_one(packet, b, directory)]
        records, data = make_records(image, search(image, functions, [int(a, 16) for a in plan["targets"]]))
        missing = sorted(set(plan["targets"]) - {hex(r["start"]) for r in records})
        print("%d functions compiled, %d of %d targets matched, missing: %s"
              % (len(functions), len(records), len(plan["targets"]), missing))
        if os.environ.get("PROBE"):
            with open(os.environ["PROBE"], "w") as out:
                for _, f in functions:
                    cs = sorted({str(w[1])[:90] for _, w in f[2] if w[0] == "symbol"})
                    out.write("%d %s | %s\n" % (len(f[1]), f[0], " ; ".join(cs)))
                    if "collect_seq" in f[0] or "serialize_entry" in f[0] or "AmountView" in f[0]:
                        (Path(os.environ["PROBE"] + ".d")).mkdir(exist_ok=True)
                        (Path(os.environ["PROBE"] + ".d") / ("%d_%s.bin" % (len(f[1]), f[0][-20:-1]))).write_bytes(f[1])
            return
        if arguments.plain:
            for title, text in plan["report"].items():
                found = sorted({len(f[1]) for _, f in functions if re.search(text, f[0])})
                print("compiled sizes, %s: %s" % (title, found))
            return
        if arguments.write:
            (packet / "bodies.bin").write_bytes(data)
            stored = dict(schema_version=1, target="node115", target_sha256=S.SHA, records=records)
            (packet / "records.json").write_text(json.dumps(stored, indent=1) + "\n", encoding="utf-8")
        else:
            old, old_data = json.loads((packet / "records.json").read_text(encoding="utf-8"))["records"], (packet / "bodies.bin").read_bytes()
            cut = lambda r, d: (r["start"], d[r["source_offset"]:r["source_offset"] + r["end"] - r["start"]])
            require([cut(r, data) for r in records] == [cut(r, old_data) for r in old], "the rebuild gives other bodies")
            print("rebuilt bodies equal the stored ones")
    replay(packet, image)
    if arguments.write or arguments.shard:
        write_shard(packet, plan, image, json.loads((packet / "records.json").read_text(encoding="utf-8"))["records"])


if __name__ == "__main__":
    main(Path(__file__).resolve().parent)
