"""Extract compiler evidence from real x86-64 object files. No node image required."""

import json
import re
import sys
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
if __name__ == "__main__" and len(sys.argv) >= 3:
    WORK = Path(sys.argv[2])
sys.path.insert(0, str(WORK / "RE-009-i3910-db-markers"))
from objects import Objects, field, label, one, refs, require  # noqa: E402

SHAPE = "06c82ec0bfd3398798fa7a12597a43424a20f215f0ad6b05836c5739d4fb6466"
SPECIAL = {322, 928}


def digest(data):
    return sha256(data).hexdigest()


class Library(Objects):
    def __init__(self, stack, folder):
        self.funcs, self.defined = {}, {}
        for path in sorted(folder.glob("*.rcgu.o")):
            elf = ELFFile(stack.enter_context(path.open("rb")))
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object ABI")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if not sym.name or not isinstance(sym["st_shndx"], int):
                    continue
                if sym["st_info"]["bind"] != "STB_LOCAL":
                    self.defined[sym.name] = elf, sym
                if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                    sec = elf.get_section(sym["st_shndx"])
                    self.funcs[sym.name] = elf, sec, sym["st_size"]

    def section(self, key, full=False):
        elf, sec, size = self.funcs[self.lookup(key)]
        require(size == len(sec.data()), "STT_FUNC extent")
        if full:
            obj = self.read(key, full)
        else:
            operands = [[o, k, a, label(elf, v)] for o, k, a, v in refs(elf, sec)]
            obj = dict(symbol=sec.name, fields=operands, body=sec.data().hex())
        obj["object"] = Path(elf.stream.name).name
        obj["body_sha256"] = digest(sec.data())
        return obj


def symbol(obj, offset):
    return field(obj, offset)[3].removeprefix(".text.")


def check_graph(objs):
    for rows in ("96", "80"):
        a, b, c = (objs[t + rows] for t in ("pair", "plain", "named"))
        require(symbol(a, 322) == c["symbol"].removeprefix(".text."), "matching write_named")
        require(symbol(a, 928) == symbol(b, 677), "matching JSON collector")
        require(symbol(c, 627) == symbol(b, 1002), "matching MessagePack collector")
    lhs, rhs = (objs["pair" + k] for k in ("96", "80"))
    require(lhs["body_sha256"] == SHAPE and len(lhs["fields"]) == 30, "writer body")
    require([i[:3] for i in lhs["fields"]] == [i[:3] for i in rhs["fields"]], "field bijection")
    require(lhs["object"] == rhs["object"], "same CGU for section symbols")
    changed = {o for o, _, _, s in lhs["fields"] if s != field(rhs, o)[3]}
    require(changed == SPECIAL, "only named and JSON specialize")
    require(lhs["data"] == rhs["data"], "same data definitions")
    for o in (263, 430, 1668):
        require(field(lhs, o)[1] == 2, "PC32 data")


def extract(folder):
    with ExitStack() as stack:
        lib = Library(stack, folder)
        def writers(size):
            return [k for k, (_, _, n) in lib.funcs.items() if n == size and "2fu11write_value17" in k]

        result = {}
        for key in writers(1752):
            a = lib.section(key, True)
            row = "96" if a["body_sha256"] == SHAPE else "80"
            result["pair" + row] = a
            result["named" + row] = lib.section(symbol(a, 322), True)
            result["plain" + row] = one(obj for k in writers(1181)
                                        if symbol(obj := lib.section(k, True), 677) == symbol(a, 928))
        check_graph(result)
        a = result["pair96"]
        src = lib.funcs[lib.lookup(a["symbol"])][0]
        loc = a["data"]["0x684"]
        offset, kind, start, name = one(loc["refs"])
        require((offset, kind) == (0, 1), "location has absolute path relocation")
        size = int.from_bytes(bytes.fromhex(loc["hex"])[8:16], "little")
        path = src.get_section_by_name(name).data()[start:start + size]
        require(path.endswith(b"serde_json-1.0.154/src/ser.rs"), "serde_json source location")
        a["path_suffix"] = "serde_json-1.0.154/src/ser.rs"
        children = {}
        for o, k, _, name in a["fields"]:
            if k == 2 or name in children or o == 322:
                continue
            if name in {"_rjem_malloc", "_rjem_sdallocx", "memcpy", "_Unwind_Resume"}:
                children[name] = None
                continue
            children[name] = lib.section(name)
        result["children"] = children
        return result


def check_typed(groups):
    for name, width in [("save_core", "168"), ("save_wide", "176")]:
        r = groups[width]
        require(r["root"]["symbol"] == ".text." + name, "typed root")
        for parent, offset, child in [("root", 44, "plain"), ("root", 82, "pair"),
                                      ("pair", 322, "named"), ("pair", 928, "json"),
                                      ("plain", 677, "json"), ("plain", 1002, "rmp"),
                                      ("named", 627, "rmp"), ("json", 1022, "snapshot")]:
            require(symbol(r[parent], offset) == r[child]["symbol"].removeprefix(".text."),
                    "typed edge " + parent + "/" + child)
        require(r["pair"]["body_sha256"] == SHAPE, "typed pair")
    for role in ("pair", "plain", "named", "json", "rmp", "snapshot"):
        a, b = (groups[idx][role] for idx in ("168", "176"))
        require(a["body"] == b["body"] and a["symbol"] != b["symbol"], "typed identity " + role)


def typed(folder):
    with ExitStack() as stack:
        lib = Library(stack, folder)
        out = {}
        for name, width in [("save_core", "168"), ("save_wide", "176")]:
            root = lib.section(name)
            pair = lib.section(symbol(root, 82))
            plain = lib.section(symbol(root, 44))
            named = lib.section(symbol(pair, 322))
            json_seq = lib.section(symbol(pair, 928))
            rmp_seq = lib.section(symbol(plain, 1002))
            snap = lib.section(symbol(json_seq, 1022))
            out[width] = dict(root=root, pair=pair, plain=plain, named=named,
                              json=json_seq, rmp=rmp_seq, snapshot=snap)
        check_typed(out)
        return out


def portable(obj):
    """Keep names and aliasing, normalize crate IDs and path-induced data extents only."""
    raw = json.loads(json.dumps(obj, sort_keys=True))
    original = "pair96" in raw
    (check_graph if original else check_typed)(raw)
    for k in (("pair80", "pair96") if original else ()):
        loc = raw[k]["data"]["0x684"]
        loc["hex"] = loc["hex"][:16] + "_" + loc["hex"][32:]
        loc["refs"][0][2] = "_"
    def simplify(x):
        if isinstance(x, dict):
            return {k: simplify(v) for k, v in x.items() if k != "object"}
        return [simplify(v) for v in x] if isinstance(x, list) else x
    text = json.dumps(simplify(raw), sort_keys=True)
    text = re.sub(r"17h[a-f0-9]{16}E", "17hE", text)
    text = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", text)
    return re.sub(r"\.llvm\.[0-9]+", ".llvm", text)


if __name__ == "__main__":
    read = typed if "--typed" in sys.argv else extract
    print(json.dumps(read(Path(sys.argv[1])), indent=2, sort_keys=True))
