"""Compare the two history-collector encodings structurally, without byte credit."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RSP

sys.path.insert(0, str(Path.cwd() / "tools"))
from unwind_compare_115 import Object, cause, load_target, require, same_code

HERE = Path(__file__).resolve().parent
VA, OTHER = 0x235F5F0, 0x237B1C0
HELPERS = {"tree_next": (0x238ECB0, 534), "call_mut": (0x292DFF0, 561),
           "do_reserve_and_handle": (0x231E050, 142)}
# Source field -> (symbol token, linked direct VA or GOT slot, RELATIVE addend)
CALLS = {
    132: ("tree_next", 0x238ECB0, None),
    154: ("call_mut", 0x292DFF0, None),
    247: ("_rjem_malloc", 0x64DF480, 0x6355830),
    484: ("tree_next", 0x238ECB0, None),
    510: ("call_mut", 0x292DFF0, None),
    621: ("do_reserve_and_handle", 0x231E050, None),
    750: ("12handle_error", 0x64DF498, 0x141E264),
    781: ("_rjem_sdallocx", 0x64DF4A0, 0x635DE30),
    789: ("_Unwind_Resume", 0x63F0A50, None),
}


def build(image):
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        shutil.copyfile(HERE / "over.rs", out / "over.rs")
        shutil.copyfile("src/node115-base/src/l1_map.rs", out / "l1_map.rs")
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
                        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
                        "-Ccodegen-units=2", "--crate-type=cdylib", "-Clto=thin", "-Csave-temps",
                        "-Clinker=/usr/bin/true", "over.rs"], cwd=out, check=True)
        symbols = {}
        for path in out.glob("over.over.*.o"):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                for name in names:
                    for key in (*HELPERS, "spec_from_iter_nested"):
                        if key in name:
                            require(key not in symbols, key)
                            symbols[key] = (name, obj, sec, off, size)
        evidence = {}
        for key, (va, size) in HELPERS.items():
            name, obj, sec, off, n = symbols[key]
            src, fields = obj.body(sec, off, n)
            require(n == size == image.fdes[va]["end"] - va, "helper extent")
            require(same_code(src, fields, image.body(va, size)), "helper body")
            status = cause(obj.frame(sec, off), image.frame(va))
            require(status in ("equal", "padding"), "helper unwind")
            evidence[key] = dict(symbol=name, hash=sha256(src).hexdigest(), fields=fields,
                                 unwind=status)
        name, obj, sec, off, size = symbols["spec_from_iter_nested"]
        require(size == 793 and off == 0, "source extent")
        frame = obj.frame(sec, off)
        code = obj.body(sec, off, size)[0]
        evidence["source"] = dict(symbol=name, code=code.hex(), sites=frame["sites"],
                                  cfa=frame["cfa"].hex(), cie=frame["cie"].hex(),
                                  personality=frame["personality"], lsda=frame["lsda"].hex(),
                                  fields={at: (k, obj.symbol(s), a) for at, (k, s, a)
                                          in obj.relocations(sec).items()})
        return json.loads(json.dumps(evidence))


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(body, 0))
    require(sum(i.size for i in rows) == len(body) and len(rows) == 186, "full decode")
    return rows


def slot(offset, width, position):
    # Only ranges accessed in the selected phase are admitted. Shared
    # space is recycled once the first accepted row has been stored.
    slots = [(0, 8, 24, "vec"), (24, 32, 8, "buffer"), (32, 40, 8, "out")]
    if position < 0x11F:
        slots += [(0x80, 0x30, 8, "capture1"), (0x30, 0x80, 32, "option1"),
                  (0xA0, 0x50, 24, "key1")]
    else:
        slots += [(0x28, 0x78, 8, "capture2"), (0x30, 0x80, 80, "iter"),
                  (0x80, 0x50, 32, "option2"), (0xC0, 0x30, 24, "key2")]
    for start, target, length, label in slots:
        if start <= offset and offset + width <= start + length:
            return target + offset - start, label
    raise ValueError(f"unmapped stack access at {position:#x}")


def stack_ref(ins):
    mem = [op for op in ins.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RSP]
    if not mem:
        return None
    op, = mem
    require(op.mem.index == op.mem.segment == 0, "indexed stack operand")
    return op.mem.disp, op.size


def check_call(a, b, evidence, image):
    at = a.address + a.size - 4
    require(at in CALLS and b.mnemonic == "call", "call site")
    key, dest, resolved = CALLS[at]
    kind, symbol, add = evidence["source"]["fields"][str(at)]
    require(add == -4 and kind == (9 if resolved else 4), "relocation kind/addend")
    if key in HELPERS:
        require(symbol == evidence[key]["symbol"] and key in symbol, "defined callee")
    else:
        require((symbol.endswith("7raw_vec12handle_error") if key == "12handle_error" else
                 symbol == key), "external callee")
    op = b"\xff\x15" if resolved else b"\xe8"
    require(a.bytes == op + bytes(4) and b.bytes[:-4] == op, "call encoding")
    dest_va = VA + b.address + b.size + int.from_bytes(b.bytes[-4:], "little", signed=True)
    require(dest_va == dest, "call destination")
    if resolved:
        require(image.slots.get(dest) == hex(resolved), "GOT target")
    return f"call {key} {dest:#x}"


def plain_lsda(sites):
    # Both functions use omitted LPStart/type tables and ULEB call sites.
    table = bytearray()
    for site in sites:
        for value in site:
            require(value >= 0, "negative ULEB")
            while value >= 128:
                table.append((value & 127) | 128)
                value >>= 7
            table.append(value)
    require(len(table) == 23, "call-site length")
    return bytes.fromhex("ffff0117") + table


def check_unwind(src, dst, mapping):
    require(bytes.fromhex(src["cie"]) == dst["cie"] and
            src["personality"] == dst["personality"] == "rust_eh_personality", "CIE")

    sites = [(mapping[s], mapping[s+n]-mapping[s], mapping[pad], action)
             for s, n, pad, action in src["sites"]]
    require(sites == dst["sites"], "LSDA ranges and landing pads")
    require(plain_lsda(src["sites"]) == bytes.fromhex(src["lsda"]) and
            plain_lsda(sites) == dst["lsda"], "LSDA bytes")
    # The first 17 bytes of code are identical. DW_CFA_advance_loc2
    # then spans the body to the instruction after the stack restore.
    a, b = bytes.fromhex(src["cfa"]).rstrip(b"\0"), dst["cfa"].rstrip(b"\0")
    pos = a.index(bytes.fromhex("03c6020e38")) + 1
    require(a[:pos] == b[:pos] and a[pos+2:] == b[pos+2:], "CFA instructions")
    require(mapping[17 + int.from_bytes(a[pos:pos+2], "little")] ==
            17 + int.from_bytes(b[pos:pos+2], "little"), "CFA advance")


def stack_text(offset):
    if offset < 0:
        raise ValueError("negative stack offset")
    if not offset:
        return "[rsp]"
    return f"[rsp + {hex(offset) if offset >= 10 else offset}]"


def verify(evidence, image, target):
    require(len(target) == image.fdes[VA]["end"] - VA == 812, "target extent")
    source = evidence["source"]
    body = bytes.fromhex(source["code"])
    require(len(body) == 793 and set(map(int, source["fields"])) == set(CALLS), "source")
    left, right = decode(body), decode(target)
    mapping = {a.address: b.address for a, b in zip(left, right, strict=True)}
    mapping[len(body)] = len(target)
    rows, classes, delta = [], Counter(), Counter()
    for a, b in zip(left, right, strict=True):
        if a.mnemonic == "call":
            reason = check_call(a, b, evidence, image)
        elif a.group(cs.CS_GRP_JUMP):
            require(a.mnemonic == b.mnemonic and a.operands[0].imm in mapping and
                    mapping[a.operands[0].imm] == b.operands[0].imm, "branch target")
            reason = f"branch {a.op_str}->{b.op_str}"
        elif a.mnemonic == "nop":
            require(b.mnemonic == "nop", "padding")
            reason = "nop"
        elif a.address == 0x269:
            require((a.mnemonic, a.op_str) == ("mov", "rdi, rsp") and
                    (b.mnemonic, b.op_str) == ("lea", "rdi, [rsp + 8]"), "reserve receiver")
            reason = "receiver vec"
        elif stack_ref(a):
            offset, width = stack_ref(a)
            wanted, label = slot(offset, width, a.address)
            require(stack_ref(b) == (wanted, width), "slot or width")
            before, after = stack_text(offset), stack_text(wanted)
            require(a.mnemonic == b.mnemonic and before in a.op_str and
                    a.op_str.replace(before, after) == b.op_str, "stack operands")
            reason = f"stack {label} {offset:#x}->{wanted:#x}"
        else:
            require(a.bytes == b.bytes, f"literal at {a.address:#x}")
            reason = "literal"
        category = reason.split()[0]
        classes[category] += 1
        delta[category] += b.size - a.size
        rows.append(f"{a.address:03x} {a.bytes.hex():30} {VA+b.address:#x} {b.bytes.hex():30} {reason}")
    require(classes["call"] == 9, "call count")
    check_unwind(source, image.frame(VA), mapping)
    return "\n".join([f"count {dict(classes)}", f"length change {dict(delta)}", *rows]) + "\n"


def check_context(image):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for start, destination in ((0x2CFB470, VA), (0x2CFC3E0, OTHER)):
        raw = image.body(start, image.fdes[start]["end"] - start)
        require(len(raw) == 354 and (start + 64, 5, "call", hex(destination)) in
                list(md.disasm_lite(raw, start)), "collector caller")
    require(image.fdes[OTHER]["end"] - OTHER == 1572, "control extent")
    ops = list(md.disasm_lite(image.body(OTHER, 1572), OTHER))
    require((0x237B256, 5, "call", "0x2445350") in ops and
            all(not (op == "call" and arg == "0x292dff0") for _, _, op, arg in ops),
            "control calls")


def main():
    image = load_target()
    check_context(image)
    evidence = build(image)
    log = verify(evidence, image, image.body(VA, 812))
    artifacts = {"collect.json": json.dumps(evidence, indent=2) + "\n", "collect.log": log}
    for name, value in artifacts.items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value)
        else:
            require((HERE / name).read_text() == value, name)
    print(*log.splitlines()[:2], sep="\n")


if __name__ == "__main__":
    main()
