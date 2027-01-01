"""RE-001 #3914. Rebuild the unwind records for four #115 lending changes."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
W = HERE.parent
BASE = W / "RE-002-node115-unwind-data-windows"
EX = runpy.run_path(str(BASE / "extract.py"))
REG = runpy.run_path(str(BASE / "register.py"))
UC = EX["unwind"]
SHARD = ROOT / "research/data-windows/l1-shared-bole-unwind.json"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SIZES = {0x2bb68e0: 2435, 0x2bb98a0: 2133, 0x5490660: 2862, 0x5491190: 4772}
EXISTING = {0x1187d2c, 0x135336c}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def build():
    for folder in ("RE-001-node115-bole-capped-change-2bb98a0",
                   "RE-001-node115-bole-three-attempts-with-caps"):
        probe = runpy.run_path(str(W / folder / "verify.py"))
        for _, pc, config, needle in probe["WINDOWS"]:
            objects = probe["Objects"](probe["build"](config))
            elf, = [e for name, (e, sym) in objects.fn.items()
                    if needle in name and sym["st_size"] == SIZES[pc]]
            yield pc, elf.stream.getvalue()
    sim = runpy.run_path(str(W / "RE-001-i3914-bole-three-attempt-5491190/check.py"))
    with tempfile.TemporaryDirectory() as tmp:
        found, defined = sim["build"](Path(tmp) / "sim")
        obj, _ = defined[found[0x5491190][0]]
        yield 0x5491190, obj.elf.stream.getvalue()


def extract(pc, blob, target):
    size = SIZES[pc]
    obj = UC.Object(blob)
    code = target.body(pc, size)
    check(target.fdes[pc]["end"] == pc+size, "target FDE")
    section, at = next_match(obj, size, code)
    raw, masks = obj.body(section, at, size)
    frame = obj.frame(section, at)
    expected = target.frame(pc)
    for k in (*UC.FIELDS, "sites", "filters"):
        extra = bytes(4) if pc == 0x5491190 and k == "cfa" else b""
        check(frame[k] == (expected[k]+extra if extra else expected[k]), f"{pc:#x} {k}")
    signature = EX["compare"].digest(frame)
    source = EX["records"]([blob], {signature: [pc]}, target)[pc]
    return dict(pc=pc, source=source, target_record=EX["compare"].digest(expected),
                raw_sha256=sha256(raw).hexdigest(), target_sha256=sha256(code).hexdigest(),
                code_relocations=len(masks))


def next_match(obj, size, code):
    matches = []
    for _, section, at, n in obj.functions():
        if n != size:
            continue
        raw, mask = obj.body(section, at, n)
        if UC.same_code(raw, mask, code) and obj.relaxed(section, at, raw, code):
            matches.append((section, at))
    match, = matches
    return match


def render(row, layout):
    pc, source = row["pc"], row["source"]
    check(source["start"] == pc and pc in SIZES, "wrong function")
    target = layout.target
    check(row["target_sha256"] == sha256(target.body(pc, SIZES[pc])).hexdigest(), "target body")
    check(row["target_record"] == EX["compare"].digest(target.frame(pc)), "target record")
    made = REG["from_object"](source, layout)
    check(isinstance(made, dict), str(made))
    if pc == 0x5491190:
        # This compiler record has four extra trailing DW_CFA_nop bytes.
        # Compare the shorter form only as a padding control. Exclude this FDE.
        fde = made["fde"]
        check(fde[-4:] == bytes(4), "nonzero frame tail")
        made["fde"] = struct.pack("<I", len(fde)-8) + fde[4:-4]
    lines = REG["lines_for"](pc, made, ("l1-shared", None), layout)
    check(isinstance(lines, list) and len(lines) == 2, str(lines))
    return lines


def outputs(rows, layout):
    check([row["pc"] for row in rows] == list(SIZES), "function list")
    results = ["start\tbytes\tresult\trecord\tfde_bytes\tlsda_bytes"]
    windows, blob = [], bytearray()
    path = HERE.relative_to(ROOT).as_posix()
    for row in rows:
        pc = row["pc"]
        lines = render(row, layout)
        verdict = "padding" if pc == 0x5491190 else "equal"
        sizes = [len(line[2]) for line in lines]
        results.append(f"{pc:#x}\t{SIZES[pc]}\t{verdict}\t{row['target_record']}\t{sizes[0]}\t{sizes[1]}")
        for section, va, data, _, _, fields in lines:
            if va in EXISTING:
                continue
            check(not any(w['address'] == va for w in windows), 'duplicate data window %#x' % va)
            digest = sha256(data).hexdigest()
            windows.append(dict(id=f"node115-bole-unwind-{va:x}", target="node115", component="l1-shared",
                label=f"BOLE reserve change {pc:#x} {section}", section=section, address=va,
                size=len(data), target_body_sha256=digest,
                source=dict(path=path+"/data.bin", encoding="binary", offset=len(blob), length=len(data),
                            body_sha256=digest), source_kind="Rust 1.95.0 object, measured link addresses",
                boundary_basis="Complete frame or exception record, fields " + repr(fields),
                evidence=path+"/records.json", relocations=None))
            blob.extend(data)
    check(len(windows) == 6, "window count")
    shard = dict(schema_version=1, windows=[], data_windows=windows)
    return {SHARD: (json.dumps(shard, indent=2)+"\n").encode(), HERE/"data.bin": bytes(blob),
            HERE/"results.tsv": ("\n".join(results)+"\n").encode()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    target = UC.load_target()
    check(UC.SHA256 == SHA, "wrong target")
    layout = REG["Layout"](target)
    path = HERE / "records.json"
    if args.rebuild:
        (ROOT / "work").mkdir(exist_ok=True)
        tempfile.tempdir = str(ROOT / "work")
        def run():
            items = dict(build())
            return [extract(pc, items[pc], target) for pc in SIZES]
        one, two = run(), run()
        check(one == two, "compiler drift")
        data = (json.dumps(one, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, "compiler records")
        print("two rebuilds and all code fields verified")
    rows = json.loads(path.read_bytes())
    out = outputs(rows, layout)
    for p, data in out.items():
        if args.write:
            p.write_bytes(data)
        check(p.read_bytes() == data, p.name)
    print("node #115", SHA)
    print(out[HERE/"results.tsv"].decode(), end="")
    print("new data bytes", len(out[HERE/"data.bin"]))


if __name__ == "__main__":
    main()
