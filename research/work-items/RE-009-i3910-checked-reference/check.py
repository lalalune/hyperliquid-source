"""RE-009 #3910. Static #115 validation, optionally with fresh linked compiler outputs."""
import argparse
from copy import deepcopy
from pathlib import Path
import json
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WI = Path("research/work-items")
REF = WI / "RE-009-i3910-storage-reference-check"
DEC = WI / "RE-009-i3910-decode-reference"
sys.path.insert(0, str(REF))
import verify
from verify import refs
from refs import require, uc
from linked import Link, digest, frame, mask, objects, source

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, B = 0x183E710, 0x41D5D90
CHILDREN = {
    A: [0x17FBB40, 0x22EBAB0, 0x264E450, 0x264E250, 0x27270F0, 0x2648E20,
        0x247CE10, 0x24F9CD0, 0x2327E80, 0x2310540, 0x188F050, 0x1681DA0,
        0x1896930, 0x18A86D0, 0x18A4F00, 0x1680CAB, 0x18A11D0],
    B: [0x176CC20, 0x1426DC0, 0x432B940, 0x43140F0, 0x1439BC0, 0x4231A30, 0x43CCD70, 0x1680CAB, 0x4232010],
}
PINS = {
    REF / "refs.py": "2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1",
    REF / "verify.py": "3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a",
}


def score(row):
    return sum(f["class"] in refs.SAME for f in row["fields"])


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path, obj):
    path.write_text(json.dumps(obj, indent=2) + "\n", encoding="utf-8")


def previous_records():
    snapshot = WI / "RE-009-i3910-storage-integration/baseline/records.json"
    return load(snapshot if snapshot.is_file() else REF/"records.json")


def baseline(target):
    require(Path(verify.__file__).resolve() == (REF/"verify.py").resolve() and
            Path(refs.__file__).resolve() == (REF/"refs.py").resolve(), "original classifier")
    require(uc.SHA256 == TARGET and digest(target.elf.data) == TARGET, "node #115")
    for path, pin in PINS.items():
        require(digest(path.read_bytes()) == pin, str(path))
    old = [x for x in previous_records() if int(x["start"], 16) in CHILDREN]
    previous = load(DEC/"records.json")
    decoded, = (x for x in previous if x["start"] == hex(B))
    reader, = (x for x in previous if x["start"] == "0x1968f20")
    def pin(rows):
        return digest(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode())
    require(pin(old) == "60f5de3bc62be61419a66165c912551b5bac2986424703f8611bf098fb59835d",
            "original archive-bin and checked-block records")
    require(pin([reader, decoded]) == "7cec8d236068429f3a90786b7cdddcfc3251bb89f38b3f3153e04c1724bfaf79",
            "decode-reference reader and conversion records")
    verify.check(target, reader)
    require((reader["bytes"], score(reader), len(reader["fields"])) == (12255, 163, 172), "prior reader")
    edges = []
    for f in reader["fields"]:
        if f["to"] not in (hex(A), hex(B)):
            continue
        at = int(reader["start"], 16) + f["offset"]
        op = b"\xe8" if f["kind"] == 4 else b"\xff\x15"
        require(target.read(at-len(op), len(op)) == op, "archive call")
        edges.append((at-len(op), at + 4 + target.node.displacement(at), f["compiled"]["size"], f["class"]))
    require(edges == [(0x19693ee, 0x64e25a8, 828, "code"), (0x196958f, A, 1685, "other"),
                      (0x1969b95, 0x64e25a8, 828, "code")] and
            target.node.pointer[0x64e25a8] == B, "prior linked reader context")
    print("prior 0x1968f20: 163/172, binary visitor 1685 B, two calls via GOT 0x64e25a8 to 0x41d5d90")
    for row in old + [decoded]:
        verify.check(target, row)
    require([score(r) for r in old + [decoded]] == [43, 9, 8], "historical scores")
    return old, decoded


def capture(target, start, binary, control):
    """No target-derived body is retained. The classifier reads #115 destinations."""
    binary = binary.resolve()
    files = objects(binary)
    with tempfile.TemporaryDirectory(dir=binary.parent) as temp:
        for p in files:
            (Path(temp)/p.name).symlink_to(p)
        rows = refs.windows(temp, target, [start, *CHILDREN[start]], refs.placer.library())
    for r in rows:
        r.pop("body")
        r["harness"] = HERE.name
    main, = (r for r in rows if r["start"] == hex(start))
    verify.check(target, main)
    print(binary.name, hex(start), len(files), "post-ThinLTO objects", verify.summary([main]), flush=True)
    link = Link(binary, files)
    va, = (v for v, names in link.names.items() if (main["symbol"], main["bytes"]) in names)
    live = link.record(main, va)
    obj = source(files, link, target, main, live)
    children = []
    # Require that each checked helper is the callee actually linked here, not
    # a second copy with the same Rust name and different downstream references.
    for c in ([] if control else CHILDREN[start]):
        users = {(e["to"], f["compiled"]["function"]) for f, e in zip(main["fields"], live["edges"], strict=True)
                 if f["to"] == hex(c) and f["class"] in ("code", "callees")}
        for loc, sym in sorted(users):
            candidates = {}
            for r in rows:
                if r["start"] != hex(c) or r["symbol"] != sym:
                    continue
                try:
                    linked = link.record(r, int(loc, 16))
                except (ValueError, KeyError):
                    continue
                verify.check(target, r)
                candidates[json.dumps(r, sort_keys=True)] = dict(record=r, live=linked)
            require(len(candidates) == 1, f"{c:#x}: {len(candidates)} compatible children at {loc}")
            children.extend(candidates.values())
    return dict(target=TARGET, record=main, elf_sha256=digest(link.img.data), object=obj,
                live=live, children=children, **link.contents(main, live))


def check_tls(target, f, edge):
    # Supplemental diagnostic only. The classifier's result is kept.
    require(f["to"] == "0x5baafe0" and f["class"] == "other", "TLS classification")
    q, ref = edge["tls"], f["compiled"]
    obj, linked = bytes.fromhex(q["body"]), bytes.fromhex(q["linked"])
    va = int(f["to"], 16)
    want = target.elf.body(va, target.elf.fdes[va]["end"] - va)
    require(len(obj) == len(linked) == len(want) == ref["size"] == 692, "TLS extent")
    require(digest(linked) == edge["sha256"], "linked TLS routine")
    (at, kind, sym, add), (at2, k2, name, add2), *rest = q["rel"]
    require((at, kind, add) == (34, 19, -4) and sym.endswith("7current7CURRENT"), "TLS GD")
    require((at2, k2, name, add2) == (at+8, 4, "__tls_get_addr", -4), "paired PLT32")
    fields = [[at-4, 16], [at2, 4]] + [[i, 4] for i, _, _, _ in rest]
    require(q["fields"] == fields and ref["fields"] == [a for a, _ in fields], "TLS mask")
    require(all(k in (2, 4, 9) for _, k, _, _ in rest), "TLS ordinary fields")
    require(digest(mask(obj, fields)) == ref["sha256"], "TLS compiler digest")
    for code in (linked, want):
        require(uc.same_code(obj, fields, code) and uc.relaxation_bytes(obj, code, at, 19, "tlsgd-gd-le"),
                "TLS GD to LE")
        require(digest(mask(code, [(a, 4) for a in ref["fields"]])) != ref["sha256"],
                "original width-only mismatch")


def replay_edge(target, at, data, f, e):
    off, kind = f["offset"], f["kind"]
    p = at + off
    require((e["offset"], e["kind"]) == (off, kind), "ELF field identity")
    slot = p + 4 + struct.unpack_from("<i", data, off)[0]
    require(e["slot"] == slot, "encoded displacement")
    ref = f["compiled"]
    want = e["value"] + e["addend"] + 4
    if kind == 9:
        k, name, addr = e["got"]
        if k == 6:
            require(not e["value"] and not addr and e["name"] == name == e["to"] == ref["undefined"],
                    "GOT import")
            return
        require(k == 8 and not name and addr == want, "local GOT relocation")
    elif kind == 4 and "plt" in e:
        ptr, raw, name = e["plt"]
        code = bytes.fromhex(raw)
        require(not e["value"] and e["name"] == name == e["to"] == ref["undefined"], "PLT import")
        require(code[:2] == b"\xff\x25" and slot + 6 + struct.unpack("<i", code[2:])[0] == ptr, "PLT slot")
        return
    else:
        require(kind in (2, 4) and want == slot, "direct link")
    require(e["to"] == hex(want - f["delta"]), "linked referent")
    if "function" in ref:
        if f["to"] == "0x5baafe0":
            check_tls(target, f, e)
        require((e["symbol"], e["size"], e["masked"]) == (ref["function"], ref["size"], ref["sha256"]),
                "linked helper")
    elif "undefined" in ref:
        require(e["symbol"] == ref["undefined"] == e["name"], "native static link")
    elif "location" in ref:
        require(e["location"] == ref["location"], "Location")
    elif "data" in ref:
        pointers = ref["pointers"]
        require([o for o, _ in e["pointers"]] == pointers, "pointer slots")
        fields = [(i, 8) for i in pointers]
        require(mask(bytes.fromhex(e["data"]), fields) == mask(bytes.fromhex(ref["data"]), fields),
                "linked data")
    else:
        require(e["arms"] == ref["arms"], "switch arms")


def contents(target, report):
    live, row = report["live"], report["record"]
    refs_seen, pointers_seen = set(), set()
    for f, e in zip(row["fields"], live["edges"], strict=True):
        ref, addr = f["compiled"], e["to"]
        if "function" in ref:
            refs_seen.add(addr)
            code = bytes.fromhex(report["bodies"][addr])
            fields = [(o, 4) for o in ref["fields"]]
            require(len(code) == e["size"] and digest(code) == e["sha256"], "linked helper body")
            require(digest(mask(code, fields)) == ref["sha256"], "linked helper mask")
        for off, pointer in e.get("pointers", []):
            pointers_seen.add(addr)
            item = report["indirect"][addr]
            node = target.node.pointer[int(f["to"], 16) + off]
            raw = bytes.fromhex(item["body"])
            if "method" in item:
                require(off == 24 and item["method"] == hex(pointer), "expected formatter address")
                require(target.elf.fdes[node]["end"] == node + len(raw), "formatter range")
            else:
                require(off == 0 and item["string"] == hex(pointer), "description address")
                require(len(raw) == struct.unpack_from("<Q", bytes.fromhex(e["data"]), 8)[0], "description size")
            require(target.read(node, len(raw)) == raw, "pointee content")
    require(refs_seen == set(report["bodies"]) and pointers_seen == set(report["indirect"]), "evidence range")


def replay(target, report, control=False):
    row, live = report["record"], report["live"]
    verify.check(target, row)
    va, start = int(live["source"], 16), int(row["start"], 16)
    n, fields = row["bytes"], row["fields"]
    data = bytes.fromhex(live["linked"])
    offsets = [(f["offset"], 4) for f in fields]
    require(len(data) == n and live["start"] == row["start"], "live range")
    require(digest(mask(data, offsets)) == row["sha256"], "ELF bytes outside operands")
    for f, edge in zip(fields, live["edges"], strict=True):
        replay_edge(target, va, data, f, edge)
    expected = frame(target.elf.frame(start))
    if start not in CHILDREN:
        if live["unwind"] == expected:
            return "equal"
        old, new = dict(expected), dict(live["unwind"])
        a, b = bytes.fromhex(old.pop("cfa")), bytes.fromhex(new.pop("cfa"))
        require(old == new and uc.trimmed(a) == uc.trimmed(b), f"{start:#x} helper unwind")
        return "padding"

    require(report["target"] == TARGET, "node digest")
    contents(target, report)
    require(live["unwind"] == expected, "root unwind")
    obj = report["object"]
    require(refs.plain(obj["name"]) == row["symbol"], "symbol")
    source_body = bytes.fromhex(obj["body"])
    require(source_body == mask(data, offsets), "unlinked source")
    require(all(source_body[i:i+4] == bytes(4) for i, _ in offsets), "unfilled relocation fields")
    require(obj["addends"] == [f["delta"] - 4 for f in fields], "object relocation addends")
    if control:
        require(not report["children"], "control scope")
        return "equal"
    expected = {(f["to"], e["to"], f["compiled"]["function"], f["compiled"]["sha256"], e["sha256"])
                for f, e in zip(fields, live["edges"], strict=True)
                if f["class"] in ("code", "callees") and int(f["to"], 16) in CHILDREN[start]}
    have = set()
    for child in report["children"]:
        helper, linked = child["record"], child["live"]
        key = (helper["start"], linked["source"], helper["symbol"], helper["sha256"],
               digest(bytes.fromhex(linked["linked"])))
        require(key not in have and key in expected, "not the actual linked child")
        have.add(key)
        replay(target, child)
    require(have == expected, "missing child")
    require({f["to"] for f in fields if f["class"] == "code"} ==
            set(map(hex, CHILDREN[start])), "every directly called Rust function")
    return "equal"


def stats(target, report):
    r, live = report["record"], report["live"]
    root = int(r["start"], 16)
    raw = target.elf.body(root, r["bytes"])
    source, elf = bytes.fromhex(report["object"]["body"]), bytes.fromhex(live["linked"])
    def agree(data):
        return sum(a == b for a, b in zip(data, raw, strict=True))
    print(f'{root:#x}: {score(r)}/{len(r["fields"])} immediate, '
          f'{agree(source)} object and {agree(elf)} ELF raw-equal of {len(raw)}, '
          f'{len(raw) - len(r["fields"])*4} outside RELA, '
          f'{len(live["unwind"]["sites"])} call sites, '
          f'{len(live["unwind"]["lsda"])//2} LSDA bytes')
    for child in report["children"]:
        c = child["record"]
        print(f'  {c["start"]}: {score(c)}/{len(c["fields"])} immediate, '
              f'{replay(target, child)} parsed unwind')


def coordinates(row):
    return (row["start"], row["bytes"], row["sha256"],
            [(f["offset"], f["kind"], f["delta"], f["to"]) for f in row["fields"]])


def compare(target, old, decoded, primary, wide):
    """Lock each previous success and the exact two control regressions."""
    table = ["window\toffset\tkind\tdelta\tnode\tprior\tprior_B\tdecode\tdecode_B\twide\twide_B\tprimary\tprimary_B"]
    helpers = ["root\thelper\toffset\tnode\tclass\tnode_B\tcompiled_B"]
    for i, (before, a, b) in enumerate(zip(old, primary, wide, strict=True)):
        row, ctrl = a["record"], b["record"]
        root = (A, B)[i]
        require(int(row["start"], 16) == root and
                coordinates(row) == coordinates(before) == coordinates(ctrl), "changed coordinates")
        if root == B:
            require(coordinates(row) == coordinates(decoded), "decode-reference coordinates")
        require(a["object"]["body"] == b["object"]["body"], "same unlinked window")
        require([int(c["record"]["start"], 16) for c in a["children"]] == CHILDREN[root], "child list")
        require(score(row) == len(row["fields"]) == (47, 16)[i], "primary reference score")
        changes = [f for f in ctrl["fields"] if f["class"] not in refs.SAME]
        require([(f["offset"], f["class"], f["compiled"]["size"]) for f in changes] ==
                [[(0x8e, "other", 150)], [(0xb8, "other", 1013)]][i], "control divergence")
        for j, f in enumerate(row["fields"]):
            cols = [row["start"], hex(f["offset"]), f["kind"], f["delta"], f["to"]]
            for record in (before, decoded if root == B else None, ctrl, row):
                if record:
                    have = record["fields"][j]
                    if record is not ctrl and have["class"] in refs.SAME:
                        require(f["class"] == have["class"], "changed successful class")
                    cols += [have["class"], have["compiled"].get("size", "-")]
                else:
                    cols += ["-", "-"]
            table.append("\t".join(map(str, cols)))
        for c in a["children"]:
            h = c["record"]
            for f in h["fields"]:
                dest = f["to"]
                va = int(dest, 16) if dest.startswith("0x") else None
                frame = target.elf.fdes.get(va)
                cols = [row["start"], h["start"], hex(f["offset"]), dest, f["class"],
                        frame["end"] - va if frame else "-", f["compiled"].get("size", "-")]
                helpers.append("\t".join(map(str, cols)))
    return {"comparison.tsv": "\n".join(table)+"\n", "children.tsv": "\n".join(helpers)+"\n"}


def collect(target, work):
    result = []
    for profile in ("primary", "wide"):
        rows = []
        for start, which in [(A, "visitor"), (B, "admission")]:
            folder = work / profile / which
            report = capture(target, start, folder / "test", profile == "wide")
            write(folder / "capture.json", report)
            rows.append(report)
        result.append(rows)
    return result


def dump(folder, primary, wide, tables):
    folder.mkdir(exist_ok=True)
    write(folder / "records.json", [z["record"] for z in primary])
    write(folder / "linked.json", [{k: v for k, v in z.items() if k != "record"} for z in primary])
    write(folder / "wide.json", wide)
    for name, text in tables.items():
        (folder / name).write_text(text, encoding="utf-8")


def replicas():
    """The two independent Linux builds differed only in the ELF digests in these records."""
    copies = load(HERE / "replicas.json")
    for run in ("fresh", "replay"):
        files = copies[run]
        for name in ("records.json", "comparison.tsv", "children.tsv", "callbacks.json"):
            require(digest((HERE/name).read_bytes()) == files[name], run + " " + name)
        for i, name in enumerate(("linked.json", "wide.json")):
            rows = load(HERE/name)
            for j, row in enumerate(rows):
                require(row["elf_sha256"] == copies["fresh"]["elf"][2*i+j], name + " first ELF")
                row["elf_sha256"] = files["elf"][2*i+j]
            serialized = (json.dumps(rows, indent=2) + "\n").encode()
            require(digest(serialized) == files[name], run + " " + name)
    print("PASS both Linux builds have identical primary, control and callback evidence except ELF digests")


def recorded():
    primary = [dict(z, record=r) for z, r in zip(load(HERE/"linked.json"), load(HERE/"records.json"), strict=True)]
    return primary, load(HERE/"wide.json")


def comparable(r):
    # Rust symbol hashes, checkout directory and link layout can change.
    # Compare every mask, reference and content fingerprint, including failures.
    row = deepcopy(r["record"])
    del row["symbol"]
    for f in row["fields"]:
        item = f["compiled"]
        item.pop("function", None)
        if "location" in item:
            loc = item["location"]
            loc[0] = refs.path_tail(loc[0]).split("index.crates.io-1949cf8c6b5b557f/")[-1]
    return [row, *(comparable(c) for c in r.get("children", ()))]


def check_all(target, old, decoded, primary, wide):
    for a in primary:
        replay(target, a)
        stats(target, a)
    for b in wide:
        replay(target, b, control=True)
    tables = compare(target, old, decoded, primary, wide)
    for title, records in [
        ("prior", old),
        ("decode-reference child", [decoded]),
        ("primary", [p["record"] for p in primary]),
        ("wide controls", [b["record"] for b in wide]),
        ("direct Rust helpers by link", [c["record"] for p in primary for c in p["children"]]),
    ]:
        print(title, verify.summary(records))
    return tables


def controls(target, primary):
    def flip(s):
        return bytes([int(s[:2], 16) ^ 1]).hex() + s[2:]

    def edge(p, test):
        return next(e for e in p["live"]["edges"] if test(e))

    cases = {
        "target": lambda p: p.update(target="0" * 64),
        "object text": lambda p: p["object"].update(body=flip(p["object"]["body"])),
        "object addend": lambda p: p["object"]["addends"].__setitem__(0, 0),
        "ELF text": lambda p: p["live"].update(linked=flip(p["live"]["linked"])),
        "operand": lambda p: p["live"]["edges"][0].update(slot=0),
        "constant": lambda p: edge(p, lambda e: "data" in e).update(data="00"),
        "GOT import": lambda p: edge(p, lambda e: e.get("got", [0])[0] == 6)["got"].__setitem__(1, "bad"),
        "local GOT": lambda p: edge(p, lambda e: e.get("got", [0])[0] == 8)["got"].__setitem__(2, 0),
        "PLT": lambda p: edge(p, lambda e: "plt" in e)["plt"].__setitem__(0, 0),
        "helper body": lambda p: p["bodies"].update({next(iter(p["bodies"])): "00"}),
        "helper size": lambda p: edge(p, lambda e: "masked" in e).update(size=1),
        "LSDA": lambda p: p["live"]["unwind"].update(lsda=""),
        "CFA": lambda p: p["live"]["unwind"].update(cfa=""),
        "missing helper": lambda p: p["children"].pop(),
        "different copy": lambda p: p["children"][0]["live"].update(source="0x0"),
        "wrong byte in helper": lambda p: p["children"][0]["live"].update(linked="00"),
    }
    for name, damage in cases.items():
        for h in primary:
            p = deepcopy(h)
            damage(p)
            try:
                replay(target, p)
            except ValueError:
                continue
            raise ValueError("control accepted: " + name)
    for kind in ("method", "string"):
        p = deepcopy(primary[0])
        indirect, = (e for e in p["indirect"].values() if kind in e)
        indirect["body"] = flip(indirect["body"])
        try:
            replay(target, p)
        except ValueError:
            continue
        raise ValueError("control accepted: altered " + kind)
    for mode in ("fields", "linked", "body"):
        p = deepcopy(primary[1])
        tls, = (e["tls"] for child in p["children"] for e in child["live"]["edges"] if "tls" in e)
        if mode == "fields":
            tls[mode][0][1] = 4
        else:
            # Damage a byte inside the 16-byte relaxation. A plain mask
            # cannot reject this. The ABI check must catch the mutation.
            before, after = tls[mode][:60], tls[mode][60:]
            tls[mode] = before + flip(after)
            if mode == "linked":
                e, = (e for c in p["children"] for e in c["live"]["edges"] if "tls" in e)
                e["sha256"] = digest(bytes.fromhex(tls[mode]))
        try:
            replay(target, p)
        except ValueError as exc:
            require(str(exc) == ("TLS mask" if mode == "fields" else "TLS GD to LE"), "TLS control")
            continue
        raise ValueError("control accepted: TLS " + mode)
    count = verify.controls(target, previous_records())
    print(f"PASS {count} original and {len(primary)*len(cases)+5} linked record corruptions refused")


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--built", type=Path, help="compare the fresh rustc objects and final ELF files here")
    args.add_argument("--self-test", action="store_true")
    opts = args.parse_args()
    target = refs.Target()
    old, decoded = baseline(target)
    if opts.built:
        current = collect(target, opts.built)
        tables = check_all(target, old, decoded, *current)
        dump(opts.built / "evidence", *current, tables)
        if opts.self_test:
            controls(target, current[0])
    replicas()
    frozen = recorded()
    tables = check_all(target, old, decoded, *frozen)
    for name, value in tables.items():
        require((HERE/name).read_text(encoding="utf-8") == value, name)
    if opts.built:
        for a, b in zip(current, frozen, strict=True):
            for r, s in zip(a, b, strict=True):
                require(comparable(r) == comparable(s), r["record"]["start"] + " rebuilt evidence")
        print("PASS fresh and recorded references agree, including control and helper differences")
    elif opts.self_test:
        controls(target, frozen[0])


if __name__ == "__main__":
    main()
