"""Issue #3911. Static placement of the node #115 TcpGreeting field formatters."""
import argparse
import json
from pathlib import Path
import re
import runpy

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "RE-012-node115-transport-visitor-placement/rebuild.py"))
read, place, require, sha, displacement = (prior[k] for k in (
    "read", "place", "require", "sha", "displacement"))
OUTERS = (0x2B40880, 0x2C7CA40, 0x2CD3E80, 0x57D12A0, 0x5AA85A0)
FIELDS = {"BroadcastGroup": (0x71, [20, 27]), "TcpId": (0x8D, [14])}


def capture(directory):
    group = prior["objects"](directory, "greeting_fields", "greeting_fields")
    result = {}
    for key in FIELDS:
        obj, name, section, source = prior["select"](group, key, 0)
        refs = []
        for off, kind, addend, (_, sec, value, size, _) in obj.rela(section):
            require(sec.startswith(".rodata"), "literal section")
            data = obj.data[sec][value:value + (size or len(obj.data[sec]))]
            refs.append(dict(offset=off, kind=kind, addend=addend, string=data.decode("ascii")))
        result[key] = dict(symbol=prior["symbol_name"](name), body=source.hex(), relocations=refs)
    return result


def live_literal(im, rodata, base):
    # The independent formatting branch selects a five- or four-byte str.
    refs = []
    for pc in (0x156F218, 0x156F27E):
        require(im.fde(pc)[:2] == (0x156F110, 0x156F383), "selector FDE")
        code = read(im, pc, 25)
        require(code[:7].hex() == "4883f205488d0d" and code[11:14].hex() == "488d35"
                and code[18:].hex() == "4885c0480f45f1", "selector instructions")
        require(read(im, displacement(pc, code, 14), 5) == b"Study", "alternative")
        refs.append(displacement(pc, code, 7))
    hits = [base + m.start() for m in re.finditer(b"Live", rodata)]
    require(len(hits) == 2 and refs[0] == refs[1] and refs[0] in hits, "Live reference")
    return refs[0], [a for a in hits if a != refs[0]]


def pair(anchor, pairs):
    ranked = sorted((abs(anchor - p), p) for p in pairs)
    require(len(ranked) == 4 and ranked[0][0] < ranked[1][0], "literal pair ambiguity")
    return [(ranked[0][1] + delta, [p + delta for _, p in ranked[1:]]) for delta in (7, 0)]


def predict(im):
    sec = im.named[".rodata"]
    base = sec["address"]
    data = read(im, base, sec["size"])
    pairs = [base + m.start() for m in re.finditer(b"DefaultSplitClientBlocks", data)]
    live = live_literal(im, data, base)
    slots = im.relative()
    methods = {}
    for outer in OUTERS:
        require(im.exact_fde(outer) == (outer, outer + 253), "outer extent")
        code = read(im, outer, 253)
        anchor = displacement(outer, code, 0x28)
        require(read(im, anchor, 37) == b"TcpGreetingsend_abcibroadcast_groupid"
                and displacement(outer, code, 0x86) == anchor + 35, "field names")
        for key, (off, _) in FIELDS.items():
            require(code[off-3:off].hex() == "4c8d05", "vtable reference")
            slot = displacement(outer, code, off) + 24
            start = slots[slot]
            if start == prior["GROUP"]:  # Already placed in the previous packet.
                require(key == "BroadcastGroup" and outer == OUTERS[0], "prior group")
                continue
            destinations = [live] if key == "TcpId" else pair(anchor, pairs)
            row = methods.setdefault(start, dict(key=key, predictions=destinations, callers=[]))
            require((row["key"], row["predictions"]) == (key, destinations), "caller disagreement")
            row["callers"].append(dict(outer=outer, name=anchor, slot=slot))
    require(len(methods) == 5, "distinct methods")
    return methods


def build(im, functions):
    rows, output = [], bytearray()
    for start, method in sorted(predict(im).items()):
        key = method["key"]
        source = bytes.fromhex(functions[key]["body"])
        refs = functions[key]["relocations"]
        require([r["offset"] for r in refs] == FIELDS[key][1], "relocation offsets")
        bindings = []
        for ref, (dest, others) in zip(refs, method["predictions"], strict=True):
            literal = ref["string"].encode()
            require(all(read(im, a, len(literal)) == literal for a in [dest, *others]),
                    "reference literal")
            bindings.append(dict(**ref, destination=dest, rejected=others))
        placed = place(source, start, bindings)
        end = start + len(source)
        require(im.exact_fde(start) == (start, end), "method extent")
        target = read(im, start, len(source))
        before = prior["compare"](source, target, refs)
        require(before["relocation_qualified"] and placed == target, "placement mismatch")
        for i, binding in enumerate(bindings):
            for bad in [binding["destination"] + 1, *binding["rejected"]]:
                wrong = bindings.copy()
                wrong[i] = dict(binding, destination=bad)
                require(place(source, start, wrong) != target, "redirect accepted")
        rows.append(dict(start=start, end=end, key=key, callers=method["callers"],
                         offset=len(output), bindings=bindings, before=before,
                         source_sha256=sha(placed), target_sha256=sha(target)))
        output.extend(placed)
    return dict(target_sha256=prior["SHA256"], functions=functions, records=rows), bytes(output)


def replay(directory=None, write=False):
    record, linked = HERE / "records.json", HERE / "placed.hex"
    funcs = capture(directory) if directory else json.loads(record.read_text(encoding="utf-8"))["functions"]
    result, code = build(prior["load_image"](), funcs)
    if write:
        require(directory is not None, "fresh objects required")
        linked.write_text(code.hex() + "\n", encoding="utf-8")
        record.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    require(result == json.loads(record.read_text(encoding="utf-8")) and code == bytes.fromhex(linked.read_text(encoding="utf-8")),
            "rebuild drift")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    rows = replay(args.target_dir, args.write)["records"]
    print(HERE.name, prior["SHA256"])
    for row in rows:
        print(hex(row["start"]), row["key"], row["before"]["raw_equal_bytes"],
              "->", row["end"] - row["start"], "raw equal")
