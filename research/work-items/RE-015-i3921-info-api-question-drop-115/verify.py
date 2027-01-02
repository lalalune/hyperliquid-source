"""Static #115 settled-question drop check including the uncredited map callee."""
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

def _strict_object_pairs_268_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("service_drop", HERE.parent / "RE-015-i3921-info-api-service-drop-115/verify.py")
service = importlib.util.module_from_spec(spec)
spec.loader.exec_module(service)
poll, require, sha = service.poll, service.require, service.sha
START, MAP, CALL = 0x29E1400, 0x24722C0, 0x297582C
FREE = "_rjem_sdallocx"
MAP_SYMBOL = "_ZN4core3ptr78drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$u32$C$u32$GT$$GT$"
RUSTC = ["rustc", "+1.95.0", "--edition", "2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
LIB = RUSTC + ["--crate-type=rlib", "-C", "linker-plugin-lto", "-C", "codegen-units=2"]
BIN = RUSTC + ["-C", "lto=thin", "-C", "codegen-units=16", "-C", "save-temps"]


def sources():
    return {**service.sources(), **{p: sha((HERE / p).read_bytes()) for p in ("question.rs", "main.rs")}}


def pc(code, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def location(image, slot):
    length, line, col = struct.unpack("<QII", image.read(slot + 8, 16))
    return [image.read(image.pointers()[slot], length).decode(), line, col]


def build(tmp, deps, wide):
    for name in ("question.rs", "main.rs"):
        shutil.copyfile(HERE / name, tmp / name)
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(LIB + (["--cfg", "wide"] if wide else []) + ["question.rs"], cwd=tmp, check=True)
    subprocess.run(BIN + ["-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={allocator}",
                          "--extern", "question=libquestion.rlib", "main.rs"], cwd=tmp, check=True)
    functions = {}
    for path in tmp.glob("main.question.*.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        for names, code, fields in poll.object_functions(raw):
            symbol = names[0]
            if "drop_in_place$LT$question..Question$GT$" in symbol:
                start = START
            elif "drop_in_place$LT$alloc..collections..btree..map..BTreeMap$LT$" in symbol:
                start = MAP
            else:
                continue
            require(start not in functions, "unique rustc section")
            relocs = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
            functions[start] = (symbol, bytes(code), relocs, poll.batch9.relocation_symbols(raw, symbol, {}))
    # Resolve the actual linked jump as well as the object relocation name.
    binary = tmp / "main"
    nm = subprocess.check_output(["nm", binary], text=True).splitlines()
    addresses = {}
    for start, (symbol, *_) in functions.items():
        addresses[start], = [int(x.split()[0], 16) for x in nm if x.endswith(" " + symbol)]
    linked = LinkedImage(binary)
    address = addresses[START]
    require(pc(linked.read(address, 65), address, 61) == addresses[MAP], "linked map drop edge")
    return functions, linked, addresses[MAP]


class LinkedImage:
    read = poll.Node.read
    pointers = poll.Node.pointers

    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = poll.batch9.sections(self.data)


def generate(node):
    directory = service.ROOT / "work/target/info-api-service-drop"
    poll.build(directory)
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp)
        for part in ("normal", "wide"):
            (path / part).mkdir()
        functions, image, helper = build(path / "normal", directory / "release/deps", False)
        alternate, _, _ = build(path / "wide", directory / "release/deps", True)
    site = pc(image.read(helper, 730), helper, 716)
    rows = {}
    for start, (symbol, body, relocs, symbols) in functions.items():
        target = node.read(start, node.fdes[start] - start)
        rows[start] = dict(start=start, end=start + len(body), symbol=poll.batch9.numbered(symbol, {}),
                           source_body_sha256=sha(body), target_sha256=sha(target), relocations=relocs,
                           relocation_symbols=symbols, comparison=poll.compare(body, target, relocs),
                           destinations=[pc(target, start, r["offset"]) for r in relocs])
    rows[START].update(id="node115-info-api-i3921-29e1400", source_offset=0)
    rows[MAP]["panic_location"] = location(image, site)
    variant = dict(source_body_sha256=sha(alternate[START][1]), callee=alternate[START][3][-1],
                   helper_size=len(alternate[MAP][1]), helper_sha256=sha(alternate[MAP][1]))
    doc = dict(work_item=HERE.name, component="info-api", target=service.TARGET, sources=sources(),
               rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
               build=[poll.BUILD, LIB, BIN], records=[rows[START]], helper=rows[MAP], wide_control=variant)
    return doc, functions[START][1], functions[MAP][1]


def check(doc, body, helper, node, panic):
    require(doc["target"] == service.TARGET and doc["sources"] == sources(), "inputs")
    require(len(doc["records"]) == 1 and doc["records"][0]["source_offset"] == 0, "one window")
    row, callee = doc["records"][0], doc["helper"]
    require(callee["symbol"] == MAP_SYMBOL and callee["panic_location"] == panic, "map and panic location")
    require(row["relocation_symbols"] == [FREE, FREE, MAP_SYMBOL], "map specialization")
    names = callee["relocation_symbols"]
    require(names[:4] == [FREE] * 4 and names[4].startswith(".data.rel.ro.") and
            names[5] == "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed", "map references")
    pairs = set()
    for r, code, start, fields, targets in (
        (row, body, START, [(27, 9), (48, 9), (61, 4)], [0x64DF4A0] * 2 + [MAP]),
        (callee, helper, MAP, [(51, 9), (586, 9), (669, 9), (709, 9), (716, 2), (722, 9)],
         [0x64DF4A0] * 4 + [0x642FBA8, 0x64DF830]),
    ):
        require(start == r["start"] and node.fdes[start] == r["end"] == start + len(code), "complete FDE")
        target = node.read(start, len(code))
        require(sha(target) == r["target_sha256"] and sha(code) == r["source_body_sha256"], "hashes")
        require(r["relocations"] == [dict(offset=o, kind=k, addend=-4, width=4) for o, k in fields], "fields")
        result = poll.compare(code, target, r["relocations"])
        require(result["relocation_qualified"] and result == r["comparison"], "unmasked difference")
        require([pc(target, start, o) for o, _ in fields] == r["destinations"] == targets, "targets")
        pairs.update(zip(r["relocation_symbols"], targets, strict=True))
    require(len(pairs) == len({s for s, _ in pairs}) == len({a for _, a in pairs}) == 4, "bijection")
    alt = doc["wide_control"]
    require(alt["source_body_sha256"] == sha(body) and alt["helper_size"] == 845 and
            alt["callee"] == MAP_SYMBOL.replace("u32", "u64"), "same caller with different callee")


def controls(doc, body, helper, node, panic):
    for label in ("map type", "panic file", "allocator", "body", "helper", "field"):
        bad, code, child = copy.deepcopy(doc), body, helper
        row = bad["records"][0]
        if label == "map type":
            row["relocation_symbols"][2] = bad["wide_control"]["callee"]
        elif label == "panic file":
            bad["helper"]["panic_location"][0] += ".bad"
        elif label == "allocator":
            row["destinations"][0] += 8
        elif label == "field":
            row["relocations"][0]["offset"] += 1
        elif label == "body":
            code = bytes([body[0] ^ 1]) + body[1:]
            row["source_body_sha256"] = sha(code)
        else:
            child = bytes([helper[0] ^ 1]) + helper[1:]
            bad["helper"]["source_body_sha256"] = sha(child)
        try:
            check(bad, code, child, node, panic)
        except ValueError:
            print("rejected", label)
        else:
            raise AssertionError(label)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    node = poll.Node()
    edge = node.read(CALL, 5)
    require(edge[0] == 0xe8 and pc(edge, CALL, 1) == START and
            "Question" in service.witnesses(node)[0][START], "service poll caller")
    panic = location(node, 0x642FBA8)
    print(HERE.name, poll.SHA)
    records, binary, callee = HERE / "records.json", HERE / "bodies.bin", HERE / "helper.bin"
    if args.generate or args.rebuild:
        rebuilt = generate(node)
        check(*rebuilt, node, panic)
        if args.generate:
            records.write_text(json.dumps(rebuilt[0], indent=2) + "\n")
            binary.write_bytes(rebuilt[1])
            callee.write_bytes(rebuilt[2])
    doc, body, helper = json.loads(records.read_text(), object_pairs_hook=_strict_object_pairs_268_0134), binary.read_bytes(), callee.read_bytes()
    check(doc, body, helper, node, panic)
    if args.rebuild:
        require(rebuilt == (doc, body, helper), "rebuild differs")
        print("rebuild identical", doc["rustc"])
    if args.self_test:
        controls(doc, body, helper, node, panic)
    print("0x29e1400", doc["records"][0]["comparison"])
    print("map edge only", doc["helper"]["comparison"], panic)
    print("wide variant", doc["wide_control"])
    print("PASS 1 FDE, 65 B, 0 non-relocation differences")


if __name__ == "__main__":
    main()
