"""Check the two real probe links, without passing the node to the linkers."""

import json
import struct
import sys
from hashlib import sha256
from pathlib import Path

from elftools.elf.elffile import ELFFile

EDGES = [
    ("root", 44, "plain"), ("root", 82, "pair"), ("pair", 322, "named"),
    ("pair", 928, "json"), ("plain", 677, "json"), ("plain", 1002, "rmp"),
    ("named", 627, "rmp"), ("json", 1022, "snapshot"),
]


def check(path, profile):
    groups = json.loads((path / (profile + ".json")).read_text())
    with (path / profile / "app").open("rb") as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name(".symtab")
        text = elf.get_section_by_name(".text")
        base, data = text["sh_addr"], text.data()
        report = {}
        for width, group in groups.items():
            starts, bodies, fields = {}, {}, {}
            for key, obj in group.items():
                name = obj["symbol"].removeprefix(".text.")
                sym, = symtab.get_symbol_by_name(name)
                pc, size = sym["st_value"], sym["st_size"]
                raw = bytes.fromhex(obj["body"])
                buf = data[pc - base:pc - base + size]
                mask = {i for o, *_ in obj["fields"] for i in range(o, o + 4)}
                if size != len(raw) or any(x != y and i not in mask
                                           for i, (x, y) in enumerate(zip(raw, buf, strict=True))):
                    raise ValueError("non-operand difference " + profile + "/" + key)
                starts[key], bodies[key] = pc, buf
                fields[key] = {o: (k, a, sym) for o, k, a, sym in obj["fields"]}
            edges = []
            for parent, off, child in EDGES:
                start = starts[parent]
                k, add, label = fields[parent][off]
                disp = struct.unpack_from("<i", bodies[parent], off)[0]
                dest = start + off + disp - add
                if (dest != starts[child] or k != 4 or add != -4
                        or bodies[parent][off - 1] not in (0xe8, 0xe9)
                        or label.removeprefix(".text.") != group[child]["symbol"].removeprefix(".text.")):
                    raise ValueError("probe call disagrees with ET_REL")
                edges.append([parent, off, child, hex(dest)])
            report[width] = dict(edges=edges, symbols={k: hex(v) for k, v in starts.items()},
                                 sha256={k: sha256(b).hexdigest() for k, b in bodies.items()})
        for role in groups["168"]:
            if report["168"]["symbols"][role] == report["176"]["symbols"][role]:
                raise ValueError("unexpected merged probe role " + role)
        return report


if __name__ == "__main__":
    print(json.dumps({k: check(Path(sys.argv[1]), k) for k in ("typed", "layout")},
                     indent=2, sort_keys=True))
