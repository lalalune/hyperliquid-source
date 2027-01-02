"""RE-002 #3929. Distinguish Hyper mpsc sender drop roles on Linux x86-64 node #115."""
import argparse
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")


def module(name, path, digest):
    assert sha256(path.read_bytes()).hexdigest() == digest, path
    spec = importlib.util.spec_from_file_location(name, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


vt = module("vtables", ITEMS/"RE-002-node115-tokio-error-vtables/compare.py",
            "ec6678576e635266a696e61f50b971d788af380287a4912d7ca3d9714bc52936")


def field(body, u, p):
    return struct.unpack_from("<i", body, p)[0]+u+p+4


def output(args, files):
    for name, content in files.items():
        if not isinstance(content, bytes):
            content = (json.dumps(content, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(content)
        elif name == "local.json":
            original = vt.get(HERE/name, "8cd2d2c3ad52c71b5fa913cf3bf4a000b13abe0022a4654aff4a260d7b7506d7")
            if args.strict_local:
                assert original == content
        else:
            assert (HERE/name).read_bytes() == content, name
        print(name, vt.digest(content))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--negative-dir", required=True, type=Path)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    parser.add_argument("--input-root", type=Path, default=Path.cwd())
    parser.add_argument("--strict-local", action="store_true")
    args = parser.parse_args()
    args.target_dir = args.target_dir.resolve()
    args.negative_dir = args.negative_dir.resolve()
    if args.build:
        assert not args.target_dir.exists()
        version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
        assert version == "rustc 1.95.0 (59807616e 2026-04-14)"
    output(args, collect(args))

waker = module("waker", ITEMS/"RE-002-node115-tokio-h2-atomic-waker/compare.py",
               "d88a556ff0c1da74a4f1bcc2d0abdf8bdd3ddaa07a331a314e327c684bf778a1")


def classify(symbol):
    if "drop_in_place$LT$futures_channel..mpsc..Sender$LT$" in symbol:
        if "core..convert..Infallible" in symbol:
            return "Infallible"
        if "bytes..bytes..Bytes$C$hyper..error..Error" in symbol:
            return "Body"
    if "9drop_slow17" in symbol:
        return "Arc"
    return None


def inspect(root):
    release = root/"release"
    exe = vt.Image(release/"hl_h2_probe")
    paths = [p for p in sorted((release/"deps").glob("hl_h2_probe-*.rcgu.o"))
             if b"9drop_slow17" in p.read_bytes()]
    objects = vt.objects(paths, classify)
    by_name = {obj["symbol"]: (obj, code) for obj, code in objects if obj["family"] == "Arc"}
    result = {}
    for role, size in (("Body", 337), ("Infallible", 275)):
        candidates = [(obj, code) for obj, code in objects if obj["family"] == role]
        obj, code = candidates[0]
        assert len(code) == 233
        assert all(c == code and o["relocations"] == obj["relocations"] for o, c in candidates)
        operands = obj["relocations"]
        assert [f["offset"] for f in operands] == [128, 158, 187, 215, 223, 229]
        assert [f["kind"] for f in operands] == [9, 9, 9, 9, 4, 9]
        assert [f["symbol"] for f in operands[:2]] == [f["symbol"] for f in operands[2:4]]
        descendants = [by_name[f["symbol"]] for f in operands[:2]]
        assert [len(c) for _, c in descendants] == [size, 107]
        linked = []
        for u, names in sorted(exe.names.items()):
            if not any(classify(name) == role for name in names):
                continue
            method = exe.body(u)
            assert vt.compare(code, method, operands)["relocation_qualified"]
            targets = []
            for q in operands[:4]:
                p = field(method, u, q["offset"])
                dest = exe.rel[p]
                assert q["symbol"] in exe.names[dest]
                helper, body = by_name[q["symbol"]]
                assert vt.compare(body, exe.body(dest), helper["relocations"])["relocation_qualified"]
                targets.append(dest)
            assert targets[:2] == targets[2:]
            linked.append(dict(method=u, targets=targets, body_sha256=vt.digest(method)))
        assert linked
        result[role] = dict(code=code, obj=obj, children=descendants,
                            copies=[x for x, _ in candidates], linked=linked)
    assert result["Body"]["code"] == result["Infallible"]["code"]
    assert result["Body"]["obj"]["symbol"] != result["Infallible"]["obj"]["symbol"]
    assert result["Body"]["children"][0][0]["symbol"] != result["Infallible"]["children"][0][0]["symbol"]
    assert result["Body"]["children"][1][0]["symbol"] == result["Infallible"]["children"][1][0]["symbol"]
    local = dict(executable_sha256=exe.sha, roles={})
    for role, source in result.items():
        local["roles"][role] = dict(objects=source["copies"], methods=source["linked"],
                                    children=[o for o, _ in source["children"]])
    return exe, result, local


def collect(args):
    waker.inputs(args)
    exe, sources, local = inspect(args.target_dir)
    old_exe, old_sources, negative = inspect(args.negative_dir)
    local["control"] = negative
    local["comparisons"] = []
    packed = bytearray()
    for role in ("Body", "Infallible"):
        src = sources[role]
        old = old_sources[role]
        assert [i for i, (a, b) in enumerate(zip(src["code"], old["code"])) if a != b] == list(range(100,106))
        assert src["code"][100:106].hex() == "f048836158fd"
        assert old["code"][100:106].hex() == "31d248875158"
        assert vt.bare(src["obj"]["relocations"]) == vt.bare(old["obj"]["relocations"])
        src["offset"] = len(packed)
        packed.extend(src["code"])
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    base = args.input_root/ITEMS/"RE-002-i3929-harness-same-extent-census"
    history = json.loads(vt.get(base/"census.json", "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf"))
    old_bodies = vt.get(base/"bodies.bin", "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3")
    old_digest = vt.digest(old_sources["Body"]["code"])
    census = [q for q in history["records"] if q["source_body_sha256"] == old_digest]
    assert len(census) == 28
    # These entries partition the two sender specializations and two additional
    # link contexts. Only the principal context of each typed method is promoted.
    groups = {
        (0x64dfda8, 0x64dfdb0): ("Body", 14, True),
        (0x64dfd98, 0x64dfdb0): ("Infallible", 12, True),
        (0x64e6fb0, 0x64dfdb0): ("Body", 1, False),
        (0x64e6fb0, 0x64e89c8): ("Body", 1, False),
    }
    seen = {g: 0 for g in groups}
    kept, separate = [], []
    children = {}
    for prior in census:
        u = prior["start"]
        native = target.body(u)
        assert len(native) == 233 and u+len(native) == prior["end"]
        assert vt.digest(native) == prior["target_body_sha256"]
        got = tuple(field(native, u, i) for i in (128, 158, 187, 215))
        assert got[:2] == got[2:]
        key = got[:2]
        role, count, keep = groups[key]
        seen[key] += 1
        src = sources[role]
        obj, code = src["obj"], src["code"]
        fields = vt.bare(obj["relocations"])
        assert fields == prior["relocations"]
        references = []
        for i, slot in enumerate(key):
            addr = target.rel[slot]
            helper, expected = src["children"][i]
            callee = target.body(addr)
            assert len(expected) == len(callee)
            check = vt.compare(expected, callee, helper["relocations"])
            assert check["relocation_qualified"]
            if i == 0:
                other = sources["Body" if role == "Infallible" else "Infallible"]
                assert len(other["children"][0][1]) != len(callee)
            children[hex(slot)] = dict(address=addr, length=len(callee), source_body_sha256=vt.digest(expected),
                                       target_body_sha256=vt.digest(callee), comparison=check)
            references.append(addr)
        pos = prior["source_offset"]
        rejected = old_bodies[pos:pos+233]
        assert rejected == old_sources[role]["code"]
        before, current = [vt.compare(raw, native, fields) for raw in (rejected, code)]
        assert before["non_relocation_difference_offsets"] == list(range(100,106))
        assert before["raw_equal_bytes"] == prior["raw_equal_bytes"]
        assert current["relocation_qualified"] and not current["raw_equal"]
        vt.negative_controls(code, native, fields)
        comparisons = {}
        for kind, image, items in (("active", exe, sources), ("control", old_exe, old_sources)):
            method = items[role]["linked"][0]["method"]
            result = vt.compare(image.body(method), native, fields)
            assert result["relocation_qualified"] == (kind == "active")
            assert not result["raw_equal"]
            comparisons[kind] = result
        local["comparisons"].append(dict(id=prior["id"], **comparisons))
        row = dict(id=prior["id"], start=u, end=target.frames[u], length=len(code),
                   role=role, got=got, helpers=references, source_body_sha256=vt.digest(code),
                   target_body_sha256=vt.digest(native), relocations=fields, prior_source_sha256=old_digest,
                   comparison=current, prior_comparison=before)
        if keep:
            row.update(source_offset=src["offset"])
            kept.append(row)
        else:
            separate.append(row)
    assert all(seen[k] == groups[k][1] for k in groups)
    assert len(kept) == 26 and len(separate) == 2
    for role in ("Body", "Infallible"):
        members = [r for r in kept if r["role"] == role]
        vectors = {tuple(field(target.body(r["start"]), r["start"], f["offset"])
                         for f in r["relocations"]) for r in members}
        assert len(vectors) == 1
        print(role, "windows", len(members), "destination vector", list(map(hex, vectors.pop())))
    for label, rows in (("registered candidates", kept), ("withheld", separate)):
        print(label, len(rows), "bytes", 233*len(rows),
              "prior", sum(r["prior_comparison"]["raw_equal_bytes"] for r in rows),
              "new", sum(r["comparison"]["raw_equal_bytes"] for r in rows))
    print("Rejected", 209*28, "non-relocation byte flips and", 6*28, "omitted fields")
    print("No complete raw matches. Negative 0.3.34 differs at +100..105")
    result = dict(target_sha256=vt.TARGET, bodies_sha256=vt.digest(packed),
                  helpers=children, records=kept, withheld=separate)
    return {"bodies.bin": bytes(packed), "records.json": result, "local.json": local}


if __name__ == "__main__":
    main()
