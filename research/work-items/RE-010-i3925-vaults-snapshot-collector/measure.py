"""Compare the collector alone and retain the same-length negative."""
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, "research/work-items/RE-010-i3925-vaults-deposit-snapshot")
from caller import (DIS, ELFFile, Image, ROOT, c, decode, destination, digest,
                    reject, relocs, require, size, v, validate)

VEC, STEP = 0x3dda220, 0x37c2a90
REFS = [STEP, c.ERROR, c.ALLOC, STEP, c.GROW, c.ERROR, c.FREE, c.RESUME]


def edges(node):
    result = []
    for start, n, pc, target in [(ROOT, 2367, 0x44ade1e, 0x3bcc440),
                                  (0x3bcc440, 354, 0x3bcc480, VEC),
                                  (ROOT, 2367, 0x44ae243, STEP)]:
        require(size(node, start) == n and node.read(pc, 1) == b"\xe8"
                and (pc+1-start, target) in decode(node, start)[1], "caller")
        result.append([start, n, pc, target, node.read(pc, 5).hex()])
    return result


def measure(node, data, control, *, padding=4):
    probe = Image(data, False)
    a, = [pc for pc, (name, _) in probe.symbols.items() if name.endswith("6gather")]
    require(probe.symbols[a][1] == size(probe, a) == size(node, VEC) == 910, "extent")
    fields, links = [], {}
    offsets = [126, 293, 318, 612, 766, 868, 898, 906]
    for im, start in ((node, VEC), (probe, a)):
        text = ELFFile(io.BytesIO(im.data)).get_section_by_name(".text")
        require(text["sh_flags"] & 4 and text["sh_addr"] <= start
                and start+910 <= text["sh_addr"]+text["sh_size"], "text")
        ins = list(DIS.disasm(im.read(start, 910), 0))
        require(ins[-1].address + ins[-1].size == 910, "partial decode")
        calls = [i for i in ins if i.mnemonic == "call"]
        require(len(ins) == 210 and [i.address+i.size-4 for i in calls] == offsets, "calls")
        require([i.address for i in ins if i.mnemonic == "mulsd"] == [339, 634], "products")
    x, y = node.read(VEC, 910), probe.read(a, 910)
    text, syms = relocs(ELFFile(io.BytesIO(data)), "text")
    require(sorted(p-a for p in text if a <= p < a+910) == offsets, "RELA")
    for off, dst in zip(offsets, REFS, strict=True):
        require(destination(x, VEC, off) == dst, "node call")
        src = destination(y, a, off)
        row = c.field(node, probe, text, syms, links, a+off, dst, src)
        op = b"\xff\x15" if row["type"] == 9 else b"\xe8"
        require(x[off-len(op):off] == y[off-len(op):off] == op, "call form")
        fields.append(dict(offset=off, **row))
    require(len(set(links.values())) == len(links), "aliased destinations")
    left = node.extract(VEC, 910, fields)
    right = probe.extract(a, 910, fields)
    for key in ("common", "frame", "table"):
        l, r = [c.checked(item, key, bytes.fromhex(item[key])) for item in (left, right)]
        if key == "frame":
            require(l[4:]+bytes(padding) == r[4:], "frame padding")
        else:
            require(l == r, key)
    require(left["sites"] == right["sites"] == [[0, 608, 0, 0], [608, 162, 872, 0],
                                                [770, 140, 0, 0]], "LSDA")
    for item in (left, right):
        require([(e["site"]-item["start"], e["landing"]-item["start"], e["action"])
                 for e in item["edges"]] == [(611, 872, 0), (765, 872, 0)], "protected calls")
    result = dict(node=left, probe=right, fields=fields,
                  node_bytes=x.hex(), probe_bytes=y.hex())
    if control:
        reject(validate, y, x, a, VEC, fields)
        masked = {o+i for o in offsets for i in range(4)}
        diff = [i for i in range(910) if x[i] != y[i] and i not in masked]
        require((len(diff), min(diff), max(diff)) == (36, 398, 445), "copy control")
        return dict(**result, outside_differences=diff)

    def compare(candidate, rows):
        require([f["offset"] for f in rows] == offsets, "missing relocation")
        return validate(candidate, x, a, VEC, rows)

    metrics = compare(y, fields)
    for i in range(910):
        bad = bytearray(y)
        bad[i] ^= 1
        reject(compare, bad, fields)
    for i in range(8):
        reject(compare, y, fields[:i]+fields[i+1:])
    reject(compare, y[:-1], fields)
    return dict(**result, metrics=metrics)


def main(first, second):
    require(first.resolve() != second.resolve(), "distinct build directories")
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA, "target")
    node = Image(binary, True)
    result = dict(target_sha256=v.SHA, callers=edges(node))
    for name in ("snapshot", "control"):
        images = [(directory/name).read_bytes() for directory in (first, second)]
        a, b = [measure(node, raw, name == "control") for raw in images]
        require(a == b, "collector records differ")
        x, y = [ELFFile(io.BytesIO(raw)) for raw in images]
        require([s.name for s in x.iter_sections()] == [s.name for s in y.iter_sections()], "sections")
        changed = []
        for sec, other in zip(x.iter_sections(), y.iter_sections(), strict=True):
            if sec["sh_type"] != "SHT_NOBITS" and sec.data() != other.data():
                require(sec.name in {".note.gnu.build-id", ".debug_info", ".rela.debug_info",
                                     ".debug_line", ".rela.debug_line", ".debug_line_str"}, "section drift")
                changed.append(sec.name)
        a["text_sha256"] = digest(x.get_section_by_name(".text").data())
        result[name] = a
        print(name, [digest(raw) for raw in images], "different sections", changed, file=sys.stderr)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
