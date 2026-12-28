# SPDX-License-Identifier: MIT
"""Follow #115 selector references and the corresponding Rust object symbols."""

from collections import defaultdict
import importlib.util

import compare as paths
from layout_build import HERE, SYMBOL
from layout_backend import require


def reader():
    # Use the end-of-block proof's ELF readers and constant checks. This
    # specialization has its own addresses, database type and front crate.
    ref = HERE.parent / "RE-009-node115-abci-end-root/record.py"
    spec = importlib.util.spec_from_file_location("root_fields", ref)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.DIRECT = {a: k for k, addresses in paths.sites.ROLES.items() for a in addresses
                  if a < 0x63F0000}
    mod.DIRECT.update({
        0x2666C80: "6l1iter", 0x2666CD0: "6l1iter",
        0x37BE6F0: "6StringNtNt", 0x46DD7F0: "RF$T$u20$as$u20$core..fmt..Display",
        0x2CEFCB0: "end_root..Directory$u20$as$u20$core..fmt..Display",
    })
    mod.GOT[0x64E0B68] = (0x150CE90, "front..Day$u20$as$u20$core..fmt..Display")
    for new, old in ((0x616BB1, 0x93A687), (0x5EADD9, 0x929B14), (0x616BB7, 0x93A68D)):
        mod.TEXT[new] = mod.TEXT.pop(old)
    mod.TEXT[0x5EE15F] = b"Out of bounds access"
    mod.NAMES[0x64510F0] = mod.NAMES.pop(0x64B7F70)
    for new, old in ((0x6451100, 0x64B7F80), (0x642D380, 0x64AA278), (0x6451118, 0x64B7F98)):
        mod.LOCATIONS[new] = mod.LOCATIONS.pop(old)
    mod.LOCATIONS[0x642FAF0] = "l1_map/entry.rs:64:17"
    mod.VTABLES[0x6451A20] = {0: (0x2DF7230, "io..error..Error"), 24: (0x5CA5610, "5Debug3fmt")}
    del mod.VTABLES[0x64B8398]
    return mod


root = reader()
elf = root.thread


class Graph:
    def __init__(self, path):
        source = (path / "original.txt").read_text().strip()
        members = sorted(path.glob("end_root*.rcgu.o"))
        require(source in {p.name for p in members}, "missing ordinary object")
        self.files = [p for p in members if p.name != source] + [path / "scheduled.o"]
        self.objects = [elf.read_object(p) for p in self.files]
        self.by_name = defaultdict(list)
        for unit in elf.functions(self.objects):
            self.by_name[unit[1]].append(unit)
        self.selector, = [u for name, rows in self.by_name.items() for u in rows if SYMBOL in name]
        require(self.selector[0] is self.objects[-1], "unrelated selector")
        original, = [u for u in elf.functions([elf.read_object(path / source)]) if SYMBOL in u[1]]
        require(original[1] == self.selector[1], "selector symbol")
        self.original = original

    def definition(self, source, field):
        # A relocation against a section defined in this object selects
        # the local definition even if other units contain the same name.
        name = field[3].removeprefix(".text.")
        choices = self.by_name.get(name, ())
        if field[4]:
            choices = [u for u in choices if u[0] is source[0]]
        if not choices:
            return None
        unit, = choices
        return unit

    def consumers(self):
        result = {}
        for token in ("6use_db17h", "9use_spawn17h"):
            unit, = [u for name, rows in self.by_name.items() if token in name for u in rows]
            result[unit[1]] = unit
        return result


def fields(target, unit, start):
    body = target.body(start)
    require(elf.qualifies(unit[2], body, unit[3]), "non-field bytes " + hex(start))
    decoded = elf.base.operands(target.disassemble(start, body), start, start + len(body))
    require(list(decoded) == [f[0] for f in unit[3]], "all external operands " + hex(start))
    for field in unit[3]:
        pos, kind, add = field[:3]
        instr, address = decoded[pos]
        require(kind in (2, 4, 9) and add == -4 and unit[2][pos:pos + 4] == bytes(4)
                and address == root.pc_target(body, start, pos), "PC operand")
        yield field, instr, address


def follow(target, graph):
    # Both data and call instructions are checked, including repeated
    # references, GOT slot contents, vtable slots and named imports.
    unit = graph.selector
    uses = graph.consumers()
    plt, globs = elf.imports(target), elf.base.globs(target)
    rows, code, sites = {}, {}, {}
    for field, _, address in fields(target, unit, paths.VA):
        pos, kind, _, symbol = field[:4]
        dest = target.relative.get(address, address)
        local = graph.definition(unit, field)
        if local:
            uses[local[1]] = local
        if address in root.DIRECT:
            pointer = address in (0x37BE6F0, 0x46DD7F0, 0x2CEFCB0)
            require(kind == (2 if pointer else 4) and root.DIRECT[address] in symbol
                    and local is not None, "direct symbol " + hex(address))
            result = {"code": root.evidence_for_code(target, address)}
        else:
            result = root.resolve(target, graph.objects, uses, unit, field, address, plt, globs)
        detail = ""
        if "code" in result:
            detail = "external"
            if local:
                native = target.body(dest)
                same = elf.qualifies(local[2], native, local[3])
                detail = "equal outside fields" if same else "different"
                code[symbol] = same
        elif "literal_hex" in result:
            detail = "literal " + repr(bytes.fromhex(result["literal_hex"]))
        elif "methods" in result:
            detail = "vtable " + " ".join(r["start"] for r in result["methods"])
        elif "target_location" in result:
            detail = f'{result["source_location"]} -> {result["target_location"]}'
        elif "text" in result:
            detail = "string " + result["text"]
        elif "import_name" in result:
            detail = "import " + result["import_name"]
        else:
            require("config_address" in result and symbol == "STATIC_CONFIG", "unclassified operand")
            detail = "configuration"
        item = [kind, hex(address), hex(dest), len(local[2]) if local else "-",
                result.get("code", {}).get("bytes", "-"), detail]
        row, offsets = rows.setdefault(symbol, (item, []))
        require(row == item, "one symbol has different destinations")
        offsets.append(hex(pos))
        sites[pos] = (symbol, address, dest)
    require(len(rows) == 69 and len(sites) == 199, "reference census")
    require(len({elf.stable(n) for n in rows}) == len(rows), "compiler label collision")
    table = ["symbol\tkind\toperand\tresolved\tobject_bytes\tnode_bytes\tobservation\tfield_offsets"]
    for name, (item, offsets) in rows.items():
        table.append("\t".join(map(str, [elf.stable(name), *item, ",".join(offsets)])))
    require(len(code) == 40 and sum(code.values()) == 25, "direct code comparisons")
    print("inspected", len(sites), "references,", len(rows), "symbols,",
          sum(code.values()), "of", len(code), "local code targets equal outside fields")
    return ("\n".join(table) + "\n").encode(), sites
