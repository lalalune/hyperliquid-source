"""Read the compiler and linked unwind of the helpers in the positive links."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd() / "research/work-items/RE-009-i3910-hub-reference"))
from capture import Link, frame, objects, require, uc
import replay as old


def helpers(node, capture):
    row, = capture["rows"]
    obj, = capture["definitions"]
    for field, edge in zip(row["fields"], obj["fields"]):
        offset = field["offset"]
        if offset in (282, 302, 898, 1011) and "callee" in edge and field["class"] == "code":
            yield str(offset), field["to"], edge["to"], field["compiled"], edge["callee"]
        if offset == 107 and field["class"] == "data":
            methods = old.methods(node, field, edge)
            for check, method in zip(methods, edge["writer"]):
                if "reserve" in check:
                    reserve, = method["reserve"]
                    yield (f"107/{method['position']}", check["reserve"], reserve["to"],
                           reserve["compiled"], reserve["linked"])


def extract(binary, capture, node):
    linked = Link(binary)
    keys = {}
    for key, va, loc, ref, code in helpers(node, capture):
        address = int(loc, 16)
        keys.setdefault(address, []).append((key, va, ref, code))
    found = {}
    for path in objects(binary):
        obj = uc.Object(path.read_bytes())
        for syms, sec, offset, n in obj.functions():
            hit = set(linked.img.symbols.get(s) for s in syms) & keys.keys()
            if not hit:
                continue
            address, = hit
            raw, mask = obj.body(sec, offset, n)
            source = obj.frame(sec, offset)
            final = linked.img.frame(address)
            require(not uc.differences(source, final), "link changed helper unwind")
            for key, va, ref, code in keys[address]:
                require(old.mask(bytes.fromhex(code), ref["fields"]) == raw and
                        mask == tuple((i, 4) for i in ref["fields"]), "helper compiler object")
                require(linked.img.body(address, n).hex() == code, "linked bytes")
                require(key not in found, "duplicate helper")
                found[key] = dict(start=va, linked=hex(address), object=raw.hex(),
                                  compiler=frame(source), linked_frame=frame(final))
    require(len(found) == sum(map(len, keys.values())), "missing helper")
    return found


def sort_calls(node, pc, body, offsets):
    """Trace the eight #115 calls for inspection, without credit for their transitive bodies."""
    calls = []
    for at in offsets:
        dest = pc + at + 4 + int.from_bytes(body[at:at + 4], "little", signed=True)
        if body[at - 2:at] == b"\xff\x15":
            require(node.section(dest) == ".got", "expected a local GOT slot")
            slot, target, op = hex(dest), node.node.pointer[dest], at - 2
        else:
            require(body[at - 1] == 0xe8, "expected a direct call")
            slot, target, op = None, dest, at - 1
        require(target in node.elf.fdes or target in node.plt, "unknown driftsort endpoint")
        calls.append(dict(pc=hex(pc + op), offset=at, slot=slot, target=hex(target),
                          import_name=node.plt.get(target)))
    require(len(calls) == 8, "sort calls")
    return calls


def verify(node, capture, evidence):
    checks = []
    for key, va, loc, ref, code in helpers(node, capture):
        item = evidence[key]
        data = old.code_check(ref, code)
        raw = bytes.fromhex(item["object"])
        pc = int(va, 16)
        size = node.elf.fdes[pc]["end"]-pc
        expected = node.elf.body(pc, size)
        require(raw == old.mask(data, ref["fields"]) == old.mask(expected, ref["fields"]) and
                size == len(raw) and item["start"] == va and item["linked"] == loc, "helper bytes")
        require(item["compiler"] == item["linked_frame"], "object and link unwind")
        source = dict(item["compiler"])
        if source["types"] is not None:
            source["types"] = tuple(source["types"])
        for k in ("cie", "cfa", "lsda"):
            if source[k] is not None:
                source[k] = bytes.fromhex(source[k])
        target = node.elf.frame(pc)
        require(source["range"] == target["range"] == size, "helper range")
        require(item["compiler"] == frame(target), "different helper unwind in #115")
        checks.append(dict(path=key, helper=va, size=size,
                           raw_object_equal=sum(a == b for a, b in zip(raw, expected)),
                           raw_link_equal=sum(a == b for a, b in zip(data, expected)),
                           offsets=ref["fields"], unwind=uc.cause(source, target)))
        if key == "1011":
            checks[-1]["target_calls"] = sort_calls(node, pc, expected, ref["fields"])
    require({x["path"] for x in checks} == set(evidence), "helper set")
    return checks


if __name__ == "__main__":
    exe, src, out = [Path(v) for v in sys.argv[1:]]
    group, = json.loads(src.read_bytes())
    result = extract(exe, group, old.refs.Target())
    out.write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
