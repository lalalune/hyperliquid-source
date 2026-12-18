"""#3923. Preserve the failed byte comparison and isolate the register differences."""
import argparse
import json
from pathlib import Path
import re
import runpy
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
prior = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-split-off/record.py"))
unwind = runpy.run_path(str(HERE.parent / "RE-009-node115-abci-history-entry-cleanup/verify.py"))["unwind"]
r, conv = prior["base"], prior["conv"]
require = r.require
VA = 0x2DD0B50
REGIONS = [(0x2DD0C02, 0x2DD0C8A), (0x2DD0D1C, 0x2DD0D3E), (0x2DD0F75, 0x2DD0F86)]
SWAP = {"rsi": "rdi", "rdi": "rsi", "esi": "edi", "edi": "esi"}


def build(root, path):
    root.mkdir()
    r.build(path, root / "split", ["-Clto=thin", "-Ccodegen-units=16"])
    unit, = conv.units(root, "split_off")
    return unit


def inside(pc):
    return any(lo <= pc < hi for lo, hi in REGIONS)


def successors(i):
    if i.mnemonic.startswith("j"):
        require(i.op_str.startswith("0x"), "indirect branch")
        yield int(i.op_str, 16)
    if i.mnemonic not in ("jmp", "ret", "ud2"):
        yield i.address + i.size


def dead(code, start, region):
    """Follow both successors until both incoming values have been overwritten."""
    todo = [(start, frozenset(["rdi", "rsi"]))]
    seen = set()
    while todo:
        pc, live = todo.pop()
        if (pc, live) in seen:
            continue
        seen.add((pc, live))
        if region and not inside(pc):
            continue  # Each exit is checked separately with both registers live.
        require(inside(pc) == region, hex(pc))
        i = code[pc]
        require(i.mnemonic not in ("call", "ret", "ud2"), "unchecked use")
        reads, writes = ({i.reg_name(x) for x in regs} for regs in i.regs_access())
        if i.mnemonic == "xor" and len(set(i.op_str.split(", "))) == 1:
            reads = set()
        for reg in live:
            aliases = {reg, "e"+reg[1:], reg[1:], reg[1:]+"l"}
            require(not aliases & reads, (hex(pc), reg, "read before overwrite"))
            if {reg, "e"+reg[1:]} & writes:
                require(i.mnemonic in ("lea", "mov", "xor"), "conditional write")
                live = live - {reg}
        if live:
            todo.extend((dest, live) for dest in successors(i))
    return len(seen)


def search(t, native, probe):
    left, right = ({i.address: i for i in t.disassemble(VA, b)} for b in (native, probe))
    require(left.keys() == right.keys(), "instruction boundaries")
    for pc, i in left.items():
        if 0x2DD0D1E in successors(i):
            require(pc == 0x2DD0D1C, "jump into zero pair")
    entries, exits, changes = set(), set(), []
    for pc, i in left.items():
        for dest in successors(i):
            if inside(pc) != inside(dest):
                (exits if inside(pc) else entries).add(dest)
        if not inside(pc):
            continue
        j = right[pc]
        require(i.size == j.size and i.mnemonic == j.mnemonic, hex(pc))
        if i.bytes != j.bytes:
            changes.append([hex(pc), i.mnemonic, i.op_str, j.op_str])
        if pc in (0x2DD0D1C, 0x2DD0D1E):
            # Two adjacent 32-bit zero idioms also clear the high halves.
            expected = ("eax", "esi") if pc == 0x2DD0D1C else ("edi", "eax")
            require(i.mnemonic == "xor" and (i.op_str, j.op_str) ==
                    tuple(x + ", " + x for x in expected), "zero pair")
        else:
            translated = re.sub(r"\b[er][sd]i\b", lambda m: SWAP[m[0]], i.op_str)
            require(translated == j.op_str, (hex(pc), translated, j.op_str))
    require(entries == {0x2DD0C02} and exits == {0x2DD0D82, 0x2DD0D3E, 0x2DD0F86}, "edges")
    visits = {}
    for pc in sorted(entries | exits):
        visits[hex(pc)] = [dead(code, pc, pc in entries) for code in (left, right)]
    return dict(instructions=len(left), changed=changes, boundary_visits=visits)


def controls(root, t, native, code, links):
    trials = {}
    for pc in (0x2DD0C0F, 0x2DD0D1C, 0x2DD0C5E):
        instruction = next(i for i in t.disassemble(VA, code) if i.address == pc)
        changed = bytearray(code)
        changed[pc - VA + instruction.size - 1] ^= 1
        try:
            search(t, native, changed)
        except ValueError:
            print("rejected operand change", hex(pc))
        else:
            raise ValueError(hex(pc))
    for link in links:
        pos = link["offset"]
        damaged = bytearray(native)
        damaged[pos] ^= 1
        decoded = r.operands(t.disassemble(VA, damaged), VA, VA + len(native))
        require(decoded[pos][1] != int(link["effective_va"], 16), "destination")
    print("rejected", len(links), "displacement mutations")
    probe = HERE / "split.rs"
    src = probe.read_text().replace("../RE-009-node115-abci-history-split-off",
                                    str(prior["HERE"]))
    for name, old, new in (("inclusive", "k < key", "k <= key"),
                           ("cutoff", "len() < 32", "len() < 31"),
                           ("width", "[u8; 32]", "[u8; 24]")):
        require(src.count(old) == 1, name)
        path = root / "split.rs"
        path.write_text(src.replace(old, new))
        _, _, body, fields = build(root / name, path)
        item = dict(length=len(body), sha256=r.sha(body))
        if len(body) == len(native):
            metric = r.compare(body, native, [f for f, _, _ in fields])
            item["differences"] = metric["non_relocation_difference_offsets"]
            require(not metric["relocation_qualified"], name)
            if all(inside(VA + p) for p in item["differences"]):
                try:
                    search(t, native, body)
                except ValueError:
                    pass
                else:
                    raise ValueError(name)
        print("rejected", name, item["length"], item.get("differences", [])[:24])
        trials[name] = item
    return trials


def audit(root, write):
    t = r.Target()
    print("RE-009 #3923 node #115", r.sha(t.data))
    conv.OUT = root / "first"
    u = build(conv.OUT, HERE / "split.rs")
    obj, sym, code, fields = u
    require(u[1:] == build(root / "second", HERE / "split.rs")[1:], "build drift")
    body = t.body(VA)
    require(len(body) == len(code) == 1582 and len(fields) == 19, "extent")
    rel = [f for f, _, _ in fields]
    metric = r.compare(code, body, rel)
    bad = metric["non_relocation_difference_offsets"]
    require(len(bad) == 17 and all(inside(VA + i) for i in bad), "unexpected difference")
    require(not any(inside(VA + f["offset"]) for f in rel), "external reference")
    print(hex(VA), "raw", metric["raw_equal_bytes"], "outside RELA",
          metric["equal_non_relocation_bytes"], "/", metric["non_relocation_bytes"], "FAIL", bad)
    conv.CODE.update({0x237BED0: (prior["VEC_FROM_ITER"],), 0x2E020B0: ("drop_in_place$LT$split..L1Map",)})
    links = conv.bind(t, r.imports(t), r.globs(t), conv.OUT / "split", VA, body, u)
    for edge in links:
        print(edge["instruction"], edge["effective_va"], edge.get("constant", edge.get("callee_body_equal", edge["source_symbol"])))
    drop, = [e for e in links if e["effective_va"] == "0x2e020b0"]
    name = drop["source_symbol"].removeprefix(".text.")
    drop["callee_body_equal"] = conv.callee_equal(t, conv.OUT / "split", 0x2E020B0, name)
    require(drop["callee_body_equal"], "local map drop")
    print("resolved local map drop", hex(0x2E020B0), "qualified")
    frame = unwind(t, VA, obj, sym, 60, 4)
    print("frame program agrees after four terminal NOPs, LSDA", frame["lsda"], "60 bytes equal")
    callers = {}
    for parent, at in ((0x2D23610, 0x2D24598), (0x2D25620, 0x2D26F21)):
        i = next(i for i in t.disassemble(parent, t.body(parent)) if i.address == at)
        require(i.mnemonic == "call" and i.operands[0].imm == VA, "caller")
        callers[hex(at)] = [hex(parent), i.bytes.hex()]
    check = search(t, body, code)
    print(callers, len(check["changed"]), "changed instructions", check["boundary_visits"])
    result = dict(controls=controls(root, t, body, code, links), target=r.sha(t.data), start=VA, end=VA+len(code), callers=callers,
                  source_sha256=r.sha(code), target_body_sha256=r.sha(body), symbol=sym,
                  relocations=rel, comparison=metric, links=links, unwind=frame, search=check)
    blob = (json.dumps(result, indent=2)+"\n").encode()
    for name, data in (("compiled.json", blob), ("body.bin", code)):
        path = HERE / name
        if write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    with TemporaryDirectory(dir=r.ROOT / "work") as tmp:
        audit(Path(tmp), parser.parse_args().write)
