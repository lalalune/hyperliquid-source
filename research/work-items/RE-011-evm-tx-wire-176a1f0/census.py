"""RE-011 #3918. Verify the two transaction conversions and shared callees."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
from io import BytesIO

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WORK = ROOT / "work/evm-pair-176a1f0"
ITEMS = ROOT / "research/work-items"
AUTH = ITEMS / "RE-011-node115-evm-auth-list-wire-1769260"
START = 0x176B400
SIGNED = 0x176A1F0


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


tx = load("tx", ITEMS / "RE-011-evm-tx-collect-1768fe0/census.py")
auth = load("auth", AUTH / "verify.py")
check = tx.check


def build(out, source):
    model = WORK / "harness"
    shutil.copytree(AUTH / "harness", model, dirs_exist_ok=True)
    main = model / "src/main.rs"
    original = main.read_text(encoding="utf-8")
    check(original.count("fn main() {") == 1, "auth harness drift")
    pins = """fn main() {
        black_box(unsigned as fn(Transaction)->TransactionWire);
        black_box(std::ptr::drop_in_place::<TxEip4844> as unsafe fn(*mut TxEip4844));
        black_box(std::ptr::drop_in_place::<TxEip7702Node> as unsafe fn(*mut TxEip7702Node));"""
    main.write_text(original.replace("fn main() {", pins) + source, encoding="utf-8")
    flags = f"--remap-path-prefix={auth.eip7702_dir(model)}={auth.VENDOR_PATH}"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release", "-j5",
                    "--manifest-path", model / "Cargo.toml", "--target-dir", out, "--", "-Csave-temps"],
                   env=dict(os.environ, RUSTFLAGS=flags), check=True)
    return [p.read_bytes() for p in sorted((out / "release/deps").glob("evm_auth*-*.rcgu.o"))]


def unit(objects, needle):
    (data, obj), = [(data, f) for data in objects if (f := tx.q.object_function(data, needle))]
    return tx.ELFFile(BytesIO(data)), obj


def table(elf, image, start, wrong=False):
    name = "unsigned" if start == START else "from_signed"
    raw = elf.get_section_by_name(".rodata." + name).data()
    rels = list(tx.relocations(elf, ".rodata." + name))
    check(len(raw) == 20 and [r[0] for r in rels] == list(range(0, 20, 4)), "table extent")
    addr = 0x4813C0 if start == START else 0x4813AC
    target = image.read(addr, 20)
    if wrong:
        target = target[4:8] + target[:4] + target[8:]
    labels = []
    for off, kind, sec, addend in rels:
        check(kind == 2 and sec.name == ".text." + name, "table symbol")
        label = start + addend - off
        check(addr + struct.unpack_from("<i", target, off)[0] == label, "jump target")
        labels.append(hex(label))
    return dict(address=hex(addr), object_hex=raw.hex(), target_hex=target.hex(),
                pc32_addends=[r[3] for r in rels], labels=labels)


def bindings(image):
    elf = tx.ELFFile(BytesIO(image.data))
    dyn = elf.get_section_by_name(".rela.dyn")
    slots = {hex(off): add for off, info, add in struct.iter_unpack("<QQq", dyn.data())
             if info == 8 and off in (0x64E22C8, 0x64DF4C0, 0x64DF4A0, 0x64E22C0, 0x6410688)}
    check(slots["0x64e22c8"] == START and slots["0x64df4c0"] == 0x1680CAB, "relative slots")
    check(slots["0x64e22c0"] == SIGNED and slots["0x6410688"] == 0x442E47, "signed slots")
    for site, opcode, dest in [(0x1769086, b"\xff\x15", 0x64E22C0), (0x434C167, b"\xff\x15", 0x64E22C8), (0x63F0A50, b"\xff\x25", 0x64EE178)]:
        data = image.read(site, 6)
        check(data[:2] == opcode and site + 6 + struct.unpack_from("<i", data, 2)[0] == dest, "indirect edge")
    plt = elf.get_section_by_name(".rela.plt")
    rel, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64EE178]
    symbol = elf.get_section(plt["sh_link"]).get_symbol(rel["r_info_sym"]).name
    check(rel["r_info_type"] == 7 and symbol == "_Unwind_Resume", "PLT symbol")
    return dict(caller=image.extent(0x434BDA0), call="0x434c167", relative=slots, plt_63f0a50=symbol)


def auth_frame(elf, name, image, f):
    fields = {p: (k, s.name, a) for p, k, s, a in tx.relocations(elf, ".eh_frame")}
    pos, = [p for p, r in fields.items() if r == (2, ".text." + name, 0)]
    section = ".gcc_except_table." + name
    check(fields[pos + 9] == (2, section, 0), "exception table relocation")
    raw = elf.get_section_by_name(".eh_frame").data()[pos-8:]
    raw = raw[:4 + int.from_bytes(raw[:4], "little")]
    target = image.read(f["fde"], 4 + int.from_bytes(image.read(f["fde"], 4), "little"))
    check(raw[12:17] == target[12:17] == struct.pack("<IB", 452, 4), "auth range")
    check(raw[21:] == target[21:] + bytes(4), "auth CFI and terminal DW_CFA_nop")
    lsda = elf.get_section_by_name(section).data()
    check(image.read(f["lsda"], len(lsda)) == lsda, "auth LSDA")
    return dict(fde=f, object_fde=raw.hex(), target_fde=target.hex(), lsda=lsda.hex())


def callbacks(image, helpers):
    """Follow the target vtables. Callback bodies are outside the object comparison."""
    elf = tx.ELFFile(BytesIO(image.data))
    slots = {off: add for off, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if info == 8 and (0x64106E0 <= off < 0x6410860 or off in (0x64DF970, 0x64DF9F0))}
    check(slots[0x64DF9F0] == 0x5C87D50, "Once::call")
    out = []
    for init, base, offset, callee in [
        (0x176D128, 0x6410810, 0x90, 0x14326A0),
        (0x176D203, 0x6410770, 0xA0, 0x176F5A0),
        (0x176D171, 0x64106F8, 0xB0, 0x1769D00),
        (0x176D1BA, 0x6410798, 0xD0, 0x176F0B0),
        (0x176D0DF, 0x6410838, 0xC0, 0x1768190),
    ]:
        row, = [h for h in helpers if h["start"] == init]
        edges = row["comparison"]["symbol_to_target"]
        check({int(v[0], 16) for v in edges.values()} == {base, 0x64106E0, 0x64DF9F0}, "Once operands")
        raw = image.read(base, 40)
        check(struct.unpack("<5Q", raw) == (0, 8, 8, 0, 0) and
              all(base + k not in slots for k in (0, 8, 16)), "vtable header")
        methods = []
        for field in (24, 32):
            method = slots[base + field]
            data = image.read(method, 48)
            check(data[27:34] == b"\x48\x8d\x96" + struct.pack("<i", offset), "signature LEA")
            if offset == 0x90:
                check(data[37:41] == b"\x31\xc9\xff\x15", "legacy zero argument")
                target = slots[method + 45 + struct.unpack_from("<i", data, 41)[0]]
            else:
                check(data[37] == 0xE8, "direct hash call")
                target = method + 42 + struct.unpack_from("<i", data, 38)[0]
            check(target == callee, "callback destination")
            methods.append(dict(field=field, method=hex(method), prefix=data.hex()))
        out.append(dict(initializer=hex(init), vtable=hex(base), raw=raw.hex(), methods=methods,
                        signature_offset=offset, target=hex(callee)))
    return out


def linked_helpers(image, objects, parent, bodies):
    # Follow the actual relocation symbols, including the two nested drops.
    pending = [parent]
    rows = []
    expected = {0x176BA60, 0x176BAE0, 0x176BBE0, 0x176BCE0, 0x176BD60, 0x176C1A0, 0x176C260,
                0x176D0DF, 0x176D128, 0x176D171, 0x176D1BA, 0x176D203}
    for caller in pending:
        for key, (dest,) in caller["comparison"]["symbol_to_target"].items():
            at = int(dest, 16)
            if at not in expected:
                continue
            name = key.removeprefix(".text.")
            check("initialize" in name or "drop_in_place" in name, "unexpected helper")
            elf, obj = unit(objects, name)
            c = tx.q.compare(image, at, obj)
            check(not c["unmasked_unequal_offsets"] and c["masked_bytes"] == c["relocations"] * 4, "helper text")
            check(c["each_symbol_one_destination"] and c["distinct_symbols_distinct_destinations"], "helper bindings")
            check(c["data_literals_unequal"] == 0, "helper data")
            row = dict(start=at, symbol=name, caller=caller["start"], source_offset=len(bodies),
                       comparison=c, relocations=obj["relocations"])
            bodies.extend(bytes.fromhex(obj["hex"]))
            expected.remove(at)
            rows.append(row)
            pending.append(row)
    check(not expected, "missing helper edge")
    return rows


def verify(image, objects):
    tables = {}
    records, bodies, literals = [], bytearray(), {}
    for binary in objects:
        literals.update(tx.q.data_symbols(binary))
    for at, needle in [(START, "unsigned"), (SIGNED, "from_signed"), (0x1769260, "from_iter_in_place"), (0x176C000, "AccessListItem")]:
        elf, obj = unit(objects, needle)
        name, = [s.name[6:] for s in elf.iter_sections() if s.name.startswith(".text.") and needle in s.name]
        for r in obj["relocations"]:
            check(r["width"] == 4 and r["addend"] == -4, "unexpected operand")
            if r["object_symbol"] in literals and r["kind"] == 2:
                r["data"] = literals[r["object_symbol"]].hex()
        c = tx.q.compare(image, at, obj)
        check(not c["unmasked_unequal_offsets"] and c["masked_bytes"] == c["relocations"] * 4, "text")
        check(c["each_symbol_one_destination"] and c["distinct_symbols_distinct_destinations"], "bindings")
        check(c["data_literals_unequal"] == int(at in (START, SIGNED)), "literal")
        f = image.extent(at)
        unwind = (auth_frame if at == 0x1769260 else tx.unwind)(elf, name, image, f)
        if at in (START, SIGNED):
            targets = c["symbol_to_target"]
            addr = "0x4813c0" if at == START else "0x4813ac"
            check(targets[".rodata." + name] == [addr] and targets["_Unwind_Resume"] == ["0x63f0a50"] and
                  any("panic_in_cleanup" in k and v == ["0x64df4c0"] for k, v in targets.items()), "edges")
            tables[name] = table(elf, image, at)
            if at == SIGNED:
                location, = [k for k in targets if k.startswith(".data.rel.ro.")]
                (off, kind, section, add), = tx.relocations(elf, location)
                check((off, kind, targets[location]) == (0, 1, ["0x6410688"]), "Location")
                check(section.data()[add:add+86] == image.read(0x442E47, 86), "panic filename")
        else:
            for parent in records[:2]:
                targets = parent["comparison"]["symbol_to_target"]
                check(targets.get(name, targets.get(".text." + name)) == [hex(at)], "callee")
        records.append(dict(start=at, end=f["end"], symbol=name, source_offset=len(bodies),
                            source_body_sha256=c["built_sha256"],
                            comparison=c, relocations=obj["relocations"], unwind=unwind))
        bodies.extend(bytes.fromhex(obj["hex"]))
    check(records[2]["comparison"]["data_literals_checked"] == 3, "authorization data")
    check(records[3]["comparison"]["symbol_to_target"] == {"_rjem_sdallocx": ["0x64df4a0"]}, "deallocation")
    helpers = linked_helpers(image, objects, records[1], bodies)
    return dict(target_sha256=tx.v.TARGET_SHA, records=records, helpers=helpers,
                table=tables, edges=bindings(image), callbacks=callbacks(image, helpers)), bytes(bodies)


def controls(image, objects, source):
    elf, obj = unit(objects, "unsigned")
    for label, altered in [("short", obj["hex"][:-2]), ("long", obj["hex"] + "00"), ("opcode", "90" + obj["hex"][2:])]:
        try:
            c = tx.q.compare(image, START, dict(obj, hex=altered))
        except ValueError as exc:
            check(label != "opcode" and "length differs" in str(exc), "boundary control")
        else:
            check(label == "opcode" and c["unmasked_unequal_offsets"] == [0], "opcode control")
        print("reject", label)
    missing = tx.q.compare(image, START, dict(obj, relocations=obj["relocations"][1:]))
    check(missing["unmasked_unequal_offsets"], "missing relocation")
    print("reject missing relocation", missing["unmasked_unequal_offsets"])
    try:
        table(elf, image, START, wrong=True)
    except ValueError as exc:
        check(str(exc) == "jump target", "wrong control failure")
        print("reject swapped table entries")
    else:
        raise ValueError("swapped entries accepted")
    changed = source.replace("gas_limit: t.gas_limit,", "gas_limit: t.nonce,", 1)
    variants = build(WORK / "a", changed)
    _, signed = unit(variants, "from_signed")
    check(len(signed["hex"]) != 4609 * 2 or tx.q.compare(image, SIGNED, signed)["unmasked_unequal_offsets"],
          "signed field control")
    print("reject signed Legacy nonce for gas limit, size", len(signed["hex"]) // 2)
    _, bad = unit(variants, "unsigned")
    if len(bad["hex"]) == len(obj["hex"]):
        c = tx.q.compare(image, START, bad)
        check(c["unmasked_unequal_offsets"], "field control")
        print("reject Legacy nonce for gas limit, unequal offsets", c["unmasked_unequal_offsets"][:12])
    else:
        print("reject Legacy nonce for gas limit, size", len(bad["hex"]) // 2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = tx.v.Image(tx.v.TARGET.read_bytes())
    print("RE-011 #3918 node #115", tx.v.TARGET_SHA)
    source = (HERE / "unsigned.rs").read_text(encoding="utf-8") + (HERE / "signed.rs").read_text(encoding="utf-8")
    objects = build(WORK / "a", source)
    result, bodies = verify(image, objects)
    other = build(WORK / "b", source)
    for needle in ["unsigned", "from_signed", "from_iter_in_place", "AccessListItem"]:
        check(unit(other, needle)[1] == unit(objects, needle)[1], "rebuild drift")
    print("Two target directories, four equal object functions and relocation lists")
    for row in result["records"]:
        c = row["comparison"]
        print(hex(row["start"]), c["raw_equal_bytes"], "/", c["target"]["size"], "raw equal, masked",
              c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"],
              "LSDA bytes", len(row["unwind"]["lsda"]) // 2)
    for h in result["helpers"]:
        c = h["comparison"]
        print(hex(h["caller"]), "->", hex(h["start"]), c["raw_equal_bytes"], "/", c["target"]["size"],
              "raw equal, masked", c["masked_bytes"], "unmasked differences", c["unmasked_unequal_offsets"])
    print(result["table"])
    print(result["edges"])
    for row in result["callbacks"]:
        print(row["initializer"], row["vtable"], [m["method"] for m in row["methods"]],
              hex(row["signature_offset"]), row["target"])
    controls(image, objects, source)
    for name, data in [("bodies.bin", bodies), ("census.json", (json.dumps(result, indent=2) + "\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name + " drift")
        print(name, tx.sha(data))
