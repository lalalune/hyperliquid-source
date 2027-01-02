#!/usr/bin/env python3
"""Seven complete DEX inventory unwind records, node #115. Static comparison only."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VOTE = HERE.with_name("RE-007-i3920-vote-number-text")
PLACEMENT = HERE.with_name("RE-007-i3920-create-perp-dex-placements")
SOURCES = {
    "filtered": ("RE-007-node115-user-chain-collectors", 813, (0x22B2120, 0x5ACA0F0)),
    "optional": ("RE-007-i3926-dex-registry-l1map-option-keys", 789, (0x22B2750, 0x5ACAB10)),
    "number": (VOTE.name, 599, (0x25D5950, 0x50BB630)),
    "create": ("RE-007-node115-dex-registry-create-perp-dex-4469de0", 2681, (0x4469DE0,)),
}


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(doc):
    return (json.dumps(doc, indent=2) + "\n").encode()


def original(key):
    packet, length, addresses = SOURCES[key]
    need(length > 0 and addresses, f"{key} empty source")
    raw = (HERE.with_name(packet) / "bodies.bin").read_bytes()
    need(len(raw) == length * len(addresses), f"{key} source extent")
    body = raw[:length]
    need(raw == body * len(addresses), f"{key} different compiled sources")
    return body


def recipe(tmp, keys):
    if keys:
        return {"crates": [
            dict(name="jem", file="src/jem.rs", lib=True, units=16),
            dict(name="collectors", file=str(HERE / "src/lib.rs"), lib=True, units=4),
            dict(name="cmp", file=str(HERE / "src/app.rs"), units=4, extern=["jem", "collectors"]),
        ]}
    # Compile the existing check unchanged. Add a caller inside its module so
    # number_text is no longer last in its .eh_frame section.
    ext = (VOTE / "src/ext.rs").read_text()
    app = (VOTE / "src/app.rs").read_text()
    close = "\n}\n\n#[cfg(test)]"
    start = "fn main() {"
    need(ext.count(close) == app.count(start) == 1, "vote source layout")
    pair = (HERE / "src/validate_pair.rs").read_text()
    (tmp / "ext.rs").write_text(ext.replace(close, "\n" + pair + close))
    call = "let _ = black_box(ext::text::validate_pair(argument(), argument()));"
    (tmp / "app.rs").write_text(app.replace(start, start + "\n    " + call))
    cfg = bp.loads_evidence((VOTE / "build.json").read_bytes())
    for crate in cfg["crates"]:
        crate["units"] = 16
        if crate["name"] in ("ext", "app"):
            crate["file"] = str(tmp / (crate["name"] + ".rs"))
    return cfg


def read_compiled(path, keys):
    raw = path.read_bytes()
    if b"from_iter" not in raw and b"number_text" not in raw:
        return {}
    obj = uc.Object(raw)
    found = {}
    for names, sh, start, length in obj.functions():
        for key in keys:
            if length != SOURCES[key][1]:
                continue
            text, _ = obj.body(sh, start, length)
            if text != original(key):
                continue
            need(key not in found, f"ambiguous {key} function")
            frame = obj.frame(sh, start)
            fields = [dict(offset=off - start, kind=kind, width=4, addend=add, symbol=obj.symbol(index))
                      for off, (kind, index, add) in sorted(obj.relocations(sh).items())
                      if start <= off < start + length]
            found[key] = dict(symbol=names[0], body_sha256=digest(text), fields=fields,
                              unwind={k: v.hex() if isinstance(v, bytes) else v
                                      for k, v in frame.items() if k in uc.FIELDS})
    return found


def build():
    compiler = load("number_text_build", VOTE / "check.py")
    found = {}
    for keys in (("filtered", "optional"), ("number",)):
        with tempfile.TemporaryDirectory() as folder:
            tmp = Path(folder)
            compiler.Build(recipe(tmp, "filtered" in keys), tmp)
            for path in sorted((tmp / "objects").glob("*.o")):
                hits = read_compiled(path, keys)
                need(not set(hits).intersection(found), "duplicate compiled function")
                found.update(hits)
    need(set(found) == set(SOURCES) - {"create"}, f"missing builds, found {list(found)}")
    return {k: found[k] for k in SOURCES if k in found}


def compare_frame(image, address, obj, source):
    fields = obj["fields"]
    need(digest(source) == obj["body_sha256"], "body digest")
    need(image.fdes[address]["end"] == address + len(source), "incomplete FDE")
    need(all(f["symbol"] and f["kind"] in (2, 4, 9) and f["width"] == 4 for f in fields), "field")
    code = bp.compare(source, image.body(address, len(source)), fields)
    need(code["relocation_qualified"], "different code")
    compiled = dict(obj["unwind"])
    for k in ("cie", "cfa", "lsda"):
        compiled[k] = bytes.fromhex(compiled[k])
    compiled["types"] = tuple(compiled["types"])
    target = image.frame(address)
    diff = uc.differences(compiled, target)
    need(not diff, f"{address:#x} {diff}")
    return ur.frame_digest(compiled), code


def corruption_controls(image, address, obj, source):
    rejected = 0

    def reject(candidate):
        try:
            compare_frame(image, address, candidate, source)
        except ValueError:
            return 1
        raise AssertionError(f"accepted corrupted frame {address:#x}")

    for key in ("cie", "cfa", "lsda"):
        data = bytes.fromhex(obj["unwind"][key])
        for i in range(len(data)):
            changed = bytearray(data)
            changed[i] ^= 1
            candidate = {**obj, "unwind": {**obj["unwind"], key: changed.hex()}}
            rejected += reject(candidate)
    for key, value in (("cfa", obj["unwind"]["cfa"] + "00000000"),
                       ("range", len(source) - 1), ("personality", "other"), ("types", ["other"])):
        rejected += reject({**obj, "unwind": {**obj["unwind"], key: value}})
    return rejected


def verify(*, write=False, rebuild=False, controls=False):
    image = uc.load_target()
    need(uc.SHA256 == SHA, "wrong node")
    file = HERE / "compiled.json"
    if write or rebuild:
        obj = build()
        need(encode(obj) == encode(build()), "two builds disagree")
        if write:
            file.write_bytes(encode(obj))
        need(encode(obj) == file.read_bytes(), "checked-in object records differ")
    obj = bp.loads_evidence(file.read_bytes())
    constructor = load("constructor_bindings", PLACEMENT / "verify.py")
    obj["create"] = constructor.verify(rebuild=rebuild or write)["object"]
    need(set(obj) == set(SOURCES), "object set")
    results, rejected, total = [], 0, 0
    for key in SOURCES:
        source = original(key)
        for address in SOURCES[key][2]:
            record, code = compare_frame(image, address, obj[key], source)
            results.append((address, key, len(source), code["raw_equal_bytes"],
                            code["non_relocation_bytes"], record))
            total += len(source)
            if controls:
                rejected += corruption_controls(image, address, obj[key], source)
    table = "start\tprobe\tbytes\traw_equal\tfixed\trecord\tresult\n"
    table += "".join(f"{a:#x}\t{k}\t{n}\t{raw}\t{fixed}\t{rec}\tequal\n"
                     for a, k, n, raw, fixed, rec in sorted(results))
    ledger = HERE / "results.tsv"
    if write:
        ledger.write_text(table)
    need(ledger.read_text() == table, "ledger differs from comparison")
    print("node115", SHA)
    print(table, end="")
    print(len(results), "exact frames,", total, "code bytes, 0x2703230 remains open")
    if controls:
        print(rejected, "corruptions rejected")
    return results, rejected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--controls", action="store_true")
    verify(**vars(parser.parse_args()))
