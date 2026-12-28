# SPDX-License-Identifier: MIT
"""RE-012 #3927. Compare compiler-generated CLI cancellation with node #115."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset(frozenset())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
ROOT = HERE.parents[2]
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
TRACE = runpy.run_path(str(HERE.parent / "RE-012-i3927-cli-future-cleanup/verify.py"))
import unwind_compare_115 as uc
from unwind_compare_115 import require

START, END, TABLE = TRACE["START"], TRACE["END"], TRACE["TABLE"]
ONE = 0x457D20
# Bind symbols by role in the earlier static trace. No helper body credit.
CALLS = {
    "4LeafKj1_Kj64_": 0x2ABDE10, "4LeafKj2_Kjde_": 0x2AC25F0,
    "4LeafKj3_Kj537_": 0x2AC24F0, "3UnwKjb_Kja_": 0x2ABC7E0,
    "1ZKj63_Kj0_": 0x2A9FF60, "_Unwind_Resume": TRACE["RESUME"],
}
SLOTS = {
    "4CellKj1_": 0x64DFDB8, "4CellKj2_": 0x64DFDC8,
    "_rjem_sdallocx": 0x64DF4A0, "16panic_in_cleanup": 0x64DF4C0,
}


def digest(data):
    return sha256(data).hexdigest()


def extract(path):
    objects = [uc.Object(p.read_bytes()) for p in sorted(path.glob("app.app.*.rcgu.o"))]
    (obj, fn), = [(o, f) for o in objects for f in o.functions()
                  if "10cli_future0" in f[0][0] and "drop_in_place" in f[0][0]]
    _, sec, offset, size = fn
    require(offset == 0 and len(obj.section(sec)) == size, "text extent")
    item = W["function"](obj, fn)
    item["unwind"] = W["unwind"](obj.frame(sec, offset))
    switch, *others = item["fields"]
    kind, sym, add = obj.relocations(sec)[switch["offset"]]
    index = obj.syms[sym][2]
    require((kind, add) == (2, -4) and obj.section_name(index) == ".rodata."+item["name"]
            and obj.section(index) == bytes(44), "table input")
    cells = []
    for at, (kind, sym, add) in sorted(obj.relocations(index).items()):
        require(at == 4*len(cells) and kind == 2 and obj.syms[sym][2:4] == (sec, 0),
                "local table cell")
        cells.append(add)
    item["addends"] = cells
    literal, = {obj.relocations(sec)[f["offset"]][1] for f in others if f["kind"] == 2}
    name, _, index, pos, length = obj.syms[literal]
    require(length == 32 and obj.section_name(index).startswith(".rodata")
            and not obj.relocations(index), "constant extent")
    item["symbol"] = obj.text(name)
    item["one"] = obj.section(index)[pos:pos+length].hex()
    return item


def build(mode):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe"
        subprocess.run(["bash", HERE/"build.sh", out, mode], cwd=ROOT, check=True)
        return extract(out)


def table(image, item):
    code = bytes.fromhex(item["body"])
    ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, 0))
    require(len(ops) == 332 and sum(i.size for i in ops) == END-START, "full decode")
    starts = {i.address for i in ops}
    cells, cases = bytearray(), []
    for j, add in enumerate(item["addends"]):
        case = add - 4*j
        require(case in starts, "case boundary")
        cases.append(case)
        cells.extend(struct.pack("<i", START+add-(TABLE+4*j)))
    pos = image._offset(".rodata", TABLE)
    require(len(cells) == 44 and cells == image.data[pos:pos+44], "table placement")
    return bytes(cells), cases


def bind(image, item, field):
    name, kind, add = field["symbol"], field["kind"], field["addend"]
    if kind == 2 and name == item["symbol"]:
        require(add in (-4, 12), "constant addend")
        return ONE, ONE+add+4
    require(add == -4, "operand addend")
    if kind == 2:
        require(field["offset"] == 34 and name == ".rodata."+item["name"], "switch symbol")
        return TABLE, TABLE
    if kind == 9:
        slot, = [slot for token, slot in SLOTS.items() if token in name]
        dest = TRACE["SLOTS"][slot]
        require(image.slots[slot] == hex(dest), "GOT binding")
        return slot, dest
    require(kind == 4, "branch kind")
    dest, = [target for token, target in CALLS.items() if token in name]
    require(dest in image.fdes or dest == TRACE["RESUME"], "branch entry")
    return dest, dest


def place(image, item):
    code = bytearray.fromhex(item["body"])
    require(len(code) == END-START and image.fdes[START]["end"] == END
            and "10cli_future0" in item["name"] and len(item["fields"]) == 48, "body extent")
    require(W["unwind"](image.frame(START)) == item["unwind"], "unwind")
    pos = image._offset(".rodata", ONE)
    require(bytes.fromhex(item["one"]) == image.data[pos:pos+32] == bytes([1])+bytes(31),
            "reset constant")
    target = image.body(START, END-START)
    raw = sum(a == b for a, b in zip(code, target, strict=True))
    positions, fields = set(), []
    for field in item["fields"]:
        at = field["offset"]
        require(0 <= at <= len(code)-4 and code[at:at+4] == bytes(4), "object operand")
        positions.update(range(at, at+4))
        base, dest = bind(image, item, field)
        struct.pack_into("<i", code, at, base+field["addend"]-(START+at))
        fields.append(dict(field, address=base, destination=dest))
    require(len(positions) == 4*48, "operand overlap")
    require(all(x == y or i in positions for i, (x, y) in enumerate(zip(code, target))), "fixed bytes")
    require(code == target, "placed bytes")
    return bytes(code), dict(start=START, end=END, fde=image.fdes[START], fields=fields,
                             raw_equal=raw, fixed_equal=len(code)-len(positions), placed_sha256=digest(code))


def context(image):
    outer = TRACE["decode"](image, 0x2AE1690, 0x2AE27B2)
    sites = [op.address for op in outer if op.mnemonic == "call" and op.op_str == hex(START)]
    copies = [op.address for op in outer if (op.mnemonic, op.op_str) == ("mov", "edx, 0x2c40")]
    require(len(sites) == 9 and len(copies) == 5, "caller and frame size")
    ops = {i.address: i for i in TRACE["decode"](image, 0x2AE41E0, 0x2AE6D66)}
    anchors = {
        0x2AE485E: "movups xmmword ptr [rbx + 0x228], xmm0",
        0x2AE487C: "mov word ptr [rbx + 0x206], 0x101",
        0x2AE489A: "movups xmmword ptr [rbx + 0x240], xmm0",
        0x2AE4B92: "lea r14, [rbx + 0x278]",
        0x2AE4BA1: "call 0x2ae6d70", 0x2AE4BAC: "mov cl, 0xb",
        0x2AE4BB6: "call 0x2ac24f0",
        0x2AE4BF2: "mov byte ptr [rbx + 0x207], 0",
        0x2AE4BF9: "mov rcx, qword ptr [rbx + 0x228]",
        0x2AE4C14: "mov byte ptr [rbx + 0x206], 0",
        0x2AE4C1B: "mov rsi, qword ptr [rbx + 0x240]",
        0x2AE4D71: "lea rdi, [rbx + 0x220]",
        0x2AE4D78: "lea rsi, [rsp + 0xcd8]", 0x2AE4D80: "mov edx, 0x168",
        0x2AE4D9E: "lea r14, [rbx + 0x220]",
        0x2AE4DA8: "call 0x2ae7fd0", 0x2AE4DB3: "mov cl, 0xc",
        0x2AE4DBD: "call 0x2ac25f0", 0x2AE5E5D: "mov byte ptr [rbx + 0x21a], cl",
    }
    for pc, code in anchors.items():
        require(ops[pc].mnemonic+" "+ops[pc].op_str == code, "poll anchor")
    copy = ops[0x2AE4D85]
    require(copy.mnemonic == "call" and copy.op_str.startswith("qword ptr [rip")
            and copy.address+copy.size+copy.disp == 0x64DF508, "copy slot")
    # Follow every local branch from the completed first poll to the next poll.
    # Calls are opaque on normal return. No exceptional edge is assumed to rejoin.
    pending, visited = [(0x2AE4BB3, 0)], set()
    milestones = [0x2AE4BF2, 0x2AE4C14, 0x2AE4D85, 0x2AE4DA8]
    while pending:
        pc, count = pending.pop()
        if (pc, count) in visited:
            continue
        visited.add((pc, count))
        require(0x2AE4BB3 <= pc <= milestones[-1], "handoff range")
        if pc in milestones:
            require(pc == milestones[count], "handoff order")
            count += 1
            if count == len(milestones):
                continue
        op = ops[pc]
        if op.group(capstone.CS_GRP_JUMP):
            require(op.operands[0].type == capstone.x86.X86_OP_IMM, "indirect branch")
            pending.append((op.operands[0].imm, count))
        require(op.mnemonic != "ret", "handoff return")
        if op.mnemonic != "jmp":
            pending.append((pc+op.size, count))
    require((milestones[-1], 3) in visited, "second poll")
    return dict(callers=sites, size_loads=copies, poll_fields={hex(k): v for k, v in anchors.items()},
                handoff=milestones, handoff_nodes=len(visited))


def compare(image, compiler, folded):
    code, record = place(image, compiler)
    cells, cases = table(image, compiler)
    record.update(table=TABLE, table_sha256=digest(cells), cases=cases, **context(image))
    other = bytes.fromhex(folded["body"])
    ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(other, 0))
    signed = [op.address for op in ops if op.mnemonic == "jle"]
    require(len(other) == 1681 and signed == [0x59D, 0x5C8, 0x668], "folded control")
    return code, cells, dict(target_sha256=uc.SHA256, records=[record],
                             control=dict(size=len(other), signed_branches=signed))


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    if args.write or args.rebuild:
        compiler, folded = build("normal"), build("fold")
    else:
        compiler = json.loads((HERE/"compiler.json").read_bytes())
        folded = json.loads((HERE/"fold.json").read_bytes())
    code, cells, result = compare(image, compiler, folded)
    for name, data in [("compiler.json", compiler), ("fold.json", folded),
                       ("records.json", result), ("placed.bin", code), ("tables.bin", cells)]:
        content = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    print("Linux x86-64 node #115", uc.SHA256)
    row, = result["records"]
    print(hex(START), len(code), "bytes,", row["raw_equal"], "raw equal,", row["fixed_equal"],
          "fixed equal,", len(row["fields"]), "fields, unwind equal")
    print("Placed", digest(code), "table", hex(TABLE), len(cells), digest(cells))
    print("Case offsets", row["cases"])
    print("Drop calls", *(hex(x) for x in row["callers"]))
    print("Size 0x2c40 at", *(hex(x) for x in row["size_loads"]))
    print("Poll 11 to 12", row["handoff_nodes"], "instructions via", *(hex(x) for x in row["handoff"]))
    print("Control", result["control"])


if __name__ == "__main__":
    main()
