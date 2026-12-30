"""#115 RE-010 #3912. Join the standalone signer table to the wallet result peers."""
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-010-i3912-standalone-signer-match"
WALLET = HERE.parent / "RE-001-node115-wallet-result"
sys.path.insert(0, str(HERE.parent / "RE-010-i3912-multisig-payload-match"))
from verify import RUST, FLAGS, ROOT, build, model, place, require, sha
from byte_progress import compare
from elftools.elf.elffile import ELFFile

SLOT, CURVE, CONVERT = 0x64e0ad8, 0x1536a90, 0x4303490
ACT, OUT = model.ACT, model.OUT
CTX, SIG = ACT + 0x300, ACT + 0x600
RDI, RSI, RDX, RCX = model.RDI, model.RSI, model.RDX, model.RCX


def raw(img, start):
    _, end = img.exact_fde(start)
    pos = img.offset(start)
    return img.blob[pos:pos+end-start]


def inputs(img):
    parent = json.loads((BASE / "records.json").read_text(encoding="utf-8"))
    peers = json.loads((WALLET / "comparison.json").read_text(encoding="utf-8"))
    require(parent["target_sha256"] == peers["target_sha256"] == model.SHA256, "input digests")
    dispatch, = parent["records"]
    require(dispatch["start"] == 0x36c2050 and
            sha(raw(img, dispatch["start"])) == dispatch["target_body_sha256"], "parent body")
    slots = {r["got_callee"]: r for r in dispatch["relocations"] if r["got_callee"]}
    require(len(slots) == 21 and slots.pop(0x3d38530)["destination"] == 0x64e8d80, "MultiSig")
    require(img.relative()[SLOT] == CURVE, "address recovery GOT")
    img.exact_fde(CURVE)
    img.exact_fde(CONVERT)
    result = []
    for w in peers["records"]:
        peer = w["peer"]
        start = peer["start"]
        entry = slots.pop(start)
        index = int(entry["symbol"].split("route_")[1].split("17h")[0])
        got = entry["destination"]
        require(got == peer["partner_slot"] and img.relative()[got] == start, "typed GOT")
        mode, number, marker = w["symbol"].split("_")
        require(mode in ("copy", "borrow"), "field access")
        require((w["end"]+15) & ~15 == start and sha(raw(img, w["start"])) ==
                w["target_body_sha256"], "wallet pair")
        require(img.exact_fde(start)[1] == peer["end"] and sha(raw(img, start)) == peer["sha256"],
                "typed peer extent")
        prep, = [p for p in w["plan"] if p["role"] == "prepare"]
        call = w["start"] + prep["offset"]
        dst = call + 4 + struct.unpack_from("<i", img.blob, img.offset(call))[0]
        require(dst == prep["observed"] == peer["predicted"], "paired digest call")
        img.exact_fde(dst)
        result.append(dict(index=index, start=start, end=peer["end"], mode=mode, number=int(number),
                           marker=int(marker), prepare=dst, wallet=w["start"], dispatch_slot=got))
    require(not slots and len({r["prepare"] for r in result}) == 20 and
            len({r["index"] for r in result}) == 20, "join")
    return result


def source(rows, reverse):
    code = (HERE / "typed.rs").read_text(encoding="utf-8")
    for r in rows:
        mode, i = r["mode"], r["index"]
        if reverse:
            mode = "borrow" if mode == "copy" else "copy"
        code += f"check!(check_{i}, {i}, {mode}, {r['number']}, {r['marker']});\n"
    return code + "pub fn exercise(){" + "".join(f"check_{r['index']}::exercise();" for r in rows) + "}"


def replay(img, rows):
    cpu = model.Machine(img)
    mem = cpu.memory
    mem.statics[SLOT] = CURVE
    output = []
    for row in rows:
        i = row["index"]
        digest = bytes(range(i, i+32))
        nonce = (1 << 64) - 1 - i
        message = struct.pack("<3Q", 27, model.STR_AREA, 27)
        for mask in range(16):
            for mode in range(4):
                calls = []

                def prepare(m):
                    require(m.regs[RSI] == ACT, "prepare receiver")
                    calls.append(1)
                    val = bytes([1]) + bytes(7) + message if mode == 1 else bytes([0]) + digest
                    mem.put_bytes(m.regs[RDI], val)

                def convert(m):
                    require(mem.bytes_at(m.regs[RDI], 24) == message, "conversion input")
                    calls.append(3)
                    m.regs[model.RAX] = 0x13579

                def recover(m):
                    require(m.regs[RSI] == SIG and mem.bytes_at(m.regs[RDX], 32) == digest,
                            "signature and digest")
                    calls.append(2)
                    address = bytes(20) if mode == 3 else bytes(reversed(range(i, i+20)))
                    reply = struct.pack("<QQ", 1, 0x24680) if mode == 2 else bytes([0]) + address
                    mem.put_bytes(m.regs[RDI], reply)

                mem.reset(0)
                mem.put_bytes(OUT, b"\xa5"*112)
                mem.write(ACT+row["number"], 8, nonce)
                mem.write(ACT+row["marker"], 1, 3)
                mem.write(CTX, 8, (1 << 63) if mask & 8 else 0)
                mem.write(CTX+8, 8, (1 << 64)-1)
                mem.write(CTX+16, 8, nonce ^ ((1 << 63) if mask & 4 else 0))
                mem.write(CTX+24, 1, 0xfe | ((mask >> 1) & 1))
                cpu.calls = {row["prepare"]: prepare, CONVERT: convert}
                cpu.slots = {CURVE: recover}
                cpu.run(row["start"], {RDI: OUT, RSI: ACT, RDX: 3 ^ (mask & 1), RCX: CTX, 8: SIG})
                tag = mem.read(OUT, 2)
                require(cpu.regs[model.RAX] == OUT, "result pointer")
                if mask:
                    require(not calls and tag == next(value for bit, value in
                            enumerate((147, 21, 96, 144)) if mask & (1 << bit)), "guard order")
                    require(mem.bytes_at(OUT+2, 110) == b"\xa5"*110, "guard write extent")
                    value = ""
                elif mode in (1, 2):
                    require(tag == 126 and calls == [1, 3 if mode == 1 else 2], "propagated error")
                    value = f"{mem.read(OUT+8, 8):x}"
                else:
                    require(tag == 418 and calls == [1, 2] and mem.read(OUT+2, 1) == 1, "Some")
                    value = mem.bytes_at(OUT+3, 20).hex()
                trace = "".join(map(str, calls)) or "0"
                output.append(f"{i} {mask} {mode} {trace} {tag} {value}\n")
    return "".join(output).encode()


def compile_rust(code):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        return build(Path(d), code)


def function(obj, row):
    elf = ELFFile(BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    i = row["index"]
    name = f"check_{i}"
    symbol, = [s for s in symbols.iter_symbols()
               if name+"17h" in s.name and s.name.count(name) == 2]
    section = elf.get_section(symbol["st_shndx"])
    body = section.data()
    require(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0 and
            section.name == ".text."+symbol.name and
            symbol["st_size"] == len(body) == row["end"]-row["start"], "complete symbol")
    delta = len(body) - 311
    require(delta in (0, 6), "extent class")
    refs = {72+delta: (4, name+"4hash17h", row["prepare"]),
            122+delta: (9, "5curve17h", SLOT), 297+delta: (4, "7convert17h", CONVERT)}
    fields = []
    for r in elf.get_section_by_name(".rela"+section.name).iter_relocations():
        off = r["r_offset"]
        kind, marker, dst = refs.pop(off)
        sym = symbols.get_symbol(r["r_info_sym"])
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        require(marker in label and sym["st_value"] == 0 and r["r_info_type"] == kind and
                r["r_addend"] == -4, "operand identity")
        fields.append(dict(offset=off, symbol=label, kind=kind, addend=-4, width=4, destination=dst))
    require(not refs, "operand coverage")
    return symbol.name, body, fields


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: x86_64-unknown-linux-gnu" in compiler, "toolchain")
    print(compiler.strip())
    blob = model.BINARY.read_bytes()
    require(sha(blob) == model.SHA256, "target")
    print("Linux x86-64 #115", model.SHA256)
    img = model.Image(blob)
    rows = inputs(img)
    expected = replay(img, rows)
    print("1280 target cases", sha(expected))
    (ROOT / "work").mkdir(exist_ok=True)
    text = source(rows, False)
    obj, output = compile_rust(text)
    require(output == expected and len(output.splitlines()) == 1280, "static replay")
    require((obj, output) == compile_rust(text), "repeat build")
    alternative = source(rows, True)
    other, result = compile_rust(alternative)
    require(result == output, "alternate behavior")
    print("Two identical object builds and one opposite load-order control")
    records, code, negatives = [], bytearray(), bytearray()
    for row in rows:
        start = row["start"]
        target = raw(img, start)
        symbol, body, fields = function(obj, row)
        _, control, alt_fields = function(other, row)
        check = compare(body, target, fields)
        negative = compare(control, target, alt_fields)
        require(check["relocation_qualified"] and place(body, start, fields) == target, "placement")
        require(not negative["relocation_qualified"] and
                all(0x16 <= off < 0x28 for off in negative["non_relocation_difference_offsets"]),
                "nonce control")
        for r in fields:
            r["destination"] += 1
            require(place(body, start, fields) != target, "shifted binding")
            r["destination"] -= 1
        require(place(body[:-1], start, fields) != target, "truncation")
        records.append(dict(**row, symbol=symbol, source_offset=len(code),
                            target_body_sha256=sha(target), target_hex=target.hex(),
                            source_body_sha256=sha(body), relocations=fields, comparison=check,
                            alternate=dict(body_sha256=sha(control), relocations=alt_fields,
                                           comparison=negative)))
        code.extend(body)
        negatives.extend(control)
        print(f"{row['index']:2} {start:#x} raw {check['raw_equal_bytes']}/{len(body)}, "
              f"{check['non_relocation_bytes']} unmasked, {len(body)} placed")
    total = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    require(len(code) == 6232, "family extent")
    print(f"20 FDEs, {total}/6232 raw, 5992/5992 unmasked, 6232/6232 placed")
    print("Rejected 60 shifted operands, 20 reversed field loads and 20 truncations")
    doc = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST+FLAGS, object_sha256=sha(obj),
               generated_rust_sha256=sha(text.encode()), replay_sha256=sha(output), records=records,
               alternate_object_sha256=sha(other), alternate_rust_sha256=sha(alternative.encode()))
    return {"records.json": json.dumps(doc, indent=2)+"\n", "rebuilt.hex": code.hex()+"\n",
            "alternate.hex": negatives.hex()+"\n"}


if __name__ == "__main__":
    for name, text in run().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == text, "stale " + name)
        print(name, sha(text.encode()))
