#!/usr/bin/env python3
"""RE-011 #3918. Check the complete two node #115 builder clone windows."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Direct call destinations in the order of the two vector copies and two cleanup paths.
TARGETS = {
    1: (0x2A1EC90, 0x2A1F3A8, 298, [0x2322710, 0x2322F80, 0x29F26D0, 0x29E5DB0]),
    2: (0x567A810, 0x567AF4D, 309, [0x5B48D60, 0x5B45D00, 0x563FCD0, 0x562A0C0]),
}
CALLERS = {
    1: {0x29A6B90: [0x29A939E, 0x29A95A3, 0x29A95F1]},
    2: {0x5601E50: [0x560473C, 0x5604934, 0x5604981],
        0x5605EE0: [0x5608717, 0x560890F, 0x5608964]},
}
GOT = {
    "memcpy": (0x64DF508, None),
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": (0x64DF498, 0x141E264),
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIS.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw(img, va, size):
    pos = img.offset(va)
    return img.blob[pos:pos + size]


def u32(data, pos=0):
    return struct.unpack_from("<I", data, pos)[0]


def decode(data, base):
    rows = list(DIS.disasm(data, base))
    check(sum(x.size for x in rows) == len(data), "partial decode")
    return rows


def symbol_name(obj, sym):
    if sym["st_info"]["type"] == "STT_SECTION":
        return obj.get_section(sym["st_shndx"]).name
    return sym.name


def object_data(obj, function):
    section = obj.get_section_by_name(".text." + function)
    body = section.data()
    syms = obj.get_section_by_name(".symtab")
    table = obj.get_section_by_name(".rela" + section.name)
    fields = []
    for r in table.iter_relocations():
        check(r["r_info_type"] in (4, 9) and r["r_addend"] == -4, "unexpected text relocation")
        fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                           addend=r["r_addend"], symbol=symbol_name(obj, syms.get_symbol(r["r_info_sym"]))))
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = {r["r_offset"]: symbol_name(obj, syms.get_symbol(r["r_info_sym"]))
            for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if r["r_info_type"] == 2 and r["r_addend"] == 0}
    ptr, = [k for k, name in refs.items() if name == section.name]
    start = ptr - 8
    lsda_name = ".gcc_except_table." + function
    check(refs[ptr+9] == lsda_name, "object LSDA pointer")
    fde = eh[start:start+4+u32(eh, start)]
    check(u32(fde, 12) == len(body) and fde[16] == 4, "object FDE range")
    lsda = obj.get_section_by_name(lsda_name).data()
    check(obj.get_section_by_name(".rela" + lsda_name) is None, "unexpected LSDA relocation")
    return body, fields, fde, lsda


def build(out, units, repeat=False, external=False):
    args = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
            "--target-dir", str(out), "--manifest-path", str(HERE / "harness/Cargo.toml")]
    if external:
        args += ["--features", "external-header"]
    args += ["--", "-Csave-temps", f"-Ccodegen-units={units}"]
    if repeat:
        args += ["-Copt-level=3"]  # same as profile, fresh rustc invocation
    print(" ".join(args).replace(str(out), "$OUT").replace(str(HERE), "$PACKET"), flush=True)
    subprocess.run(args, env=dict(os.environ, CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0"), check=True)
    linked = ELFFile(io.BytesIO((out / "release/builder_clone").read_bytes()))
    func, = [s for s in linked.get_section_by_name(".symtab").iter_symbols()
             if "builder_clone..SealedBlock$u20$as$u20$core..clone..Clone" in s.name
             and s["st_info"]["type"] == "STT_FUNC"]
    matches = []
    for p in sorted((out / "release/deps").glob("builder_clone-*.builder_clone.*-cgu.*.rcgu.o")):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for symbol in obj.get_section_by_name(".symtab").iter_symbols():
            if symbol.name != func.name or symbol["st_info"]["type"] != "STT_FUNC":
                continue
            if symbol["st_size"] == func["st_size"]:
                check(symbol["st_value"] == 0, "shared text section")
                item = object_data(obj, func.name)
                check(len(item[0]) == func["st_size"], "STT_FUNC extent differs from section")
                matches.append(item)
    check(matches and all(x == matches[0] for x in matches), "object missing or ambiguous")
    return func.name, *matches[0]


def validate(native, body, fields, start):
    # Check unmasked bytes and separately require each known call displacement.
    result = compare(body, native, fields)
    check(result["relocation_qualified"], "non-relocation difference")
    for field in fields:
        off = field["offset"]
        displacement, = struct.unpack_from("<i", native, off)
        check(start + off + 4 + displacement == field["destination"], "changed call")
    return result


def observe(img, fdes, units, item, offset):
    symbol, body, fields, source_fde, lsda = item
    a, b, count, helpers = TARGETS[units]
    check(img.exact_fde(a) == (a, b) and b - a == len(body), "extent")
    native = raw(img, a, b - a)
    rows = decode(native, a)
    check(len(rows) == count, "instruction count")
    check(any(i.mnemonic == "ret" for i in rows), "missing return")
    check(rows[-1].mnemonic == "call", "unexpected landing pad end")
    caller_sites = []
    for parent, sites in CALLERS[units].items():
        lo, hi = img.exact_fde(parent)
        insns = decode(raw(img, lo, hi - lo), lo)
        found = [i for i in insns if i.mnemonic == "call" and i.bytes[0] == 0xe8 and i.operands[0].imm == a]
        check([i.address for i in found] == sites, "caller sites")
        caller_sites.extend(dict(builder=parent, va=i.address, raw=i.bytes.hex()) for i in found)
    calls = {}
    dynamic = []
    for i in rows:
        if i.mnemonic != "call":
            continue
        if i.bytes[0] == 0xe8:
            calls[i.address - a + 1] = (4, i.operands[0].imm)
        elif i.bytes[:2] == b"\xff\x15":
            calls[i.address - a + 2] = (9, i.address + i.size + i.disp)
        else:
            dynamic.append(dict(va=i.address, raw=i.bytes.hex(), operand=i.op_str))
    check([v["raw"] for v in dynamic] == ["ff10", "ff5020"], "dynamic call sites")
    check(len(fields) == len(calls) == 13 and sorted(calls) == [f["offset"] for f in fields], "relocation coverage")
    strides = []
    direct = 0
    for f in fields:
        off, name = f["offset"], f["symbol"]
        kind, dest = calls[off]
        check(f["kind"] == kind and body[off:off+4] == bytes(4), "call encoding")
        f["destination"] = dest
        if kind == 9:
            slot, target = GOT[name]
            check(dest == slot and img.relative().get(slot) == target, "GOT slot")
            f["resolved"] = target
        elif name == "_Unwind_Resume":
            check(dest == 0x63F0A50 and raw(img, dest, 2) == b"\xff\x25", "unwind PLT")
            delta, = struct.unpack("<i", raw(img, dest + 2, 4))
            check(dest + 6 + delta == 0x64EE178, "unwind slot")
        else:
            stride = [336, 768, 768, 336][direct]
            check(dest == helpers[direct], "helper address")
            role = ["vec..Vec", "vec..Vec", "alloy_consensus..block..header..Header",
                    "alloy_consensus..transaction..envelope..EthereumTxEnvelope"][direct]
            check(role in name and ("5clone" if direct < 2 else "drop_in_place") in name, "helper type " + name)
            start, end = img.exact_fde(dest)
            matches = [i for i in decode(raw(img, start, end-start), start)
                       if i.mnemonic in ("lea", "add", "imul", "mov") and hex(stride) in i.op_str]
            check(matches, "missing vector stride")
            strides.append(dict(va=dest, end=end, stride=stride, evidence_va=matches[0].address,
                                raw=matches[0].bytes.hex(), text=matches[0].mnemonic + " " + matches[0].op_str))
            direct += 1
    check(direct == 4, "missing helpers")
    metrics = validate(native, body, fields, a)
    for i in range(len(native)):
        mutant = bytearray(native)
        mutant[i] ^= 1
        try:
            validate(mutant, body, fields, a)
        except ValueError as e:
            check(str(e) in ("non-relocation difference", "changed call"), "mutation failure")
        else:
            raise ValueError(f"accepted changed byte {i}")
    fde = fdes[a]
    target_fde = raw(img, fde["fde"], 4+u32(raw(img, fde["fde"], 4)))
    check(target_fde[16] == 4 and source_fde[12:17] == target_fde[12:17], "FDE header")
    check(source_fde[21:].rstrip(b"\0") == target_fde[21:].rstrip(b"\0"), "CFI instructions")
    check(lsda and raw(img, fde["lsda"], len(lsda)) == lsda, "LSDA bytes")
    print(f"{a:#x}..{b:#x} {count} insns {len(body)} bytes",
          f"raw={metrics['raw_equal_bytes']} reloc={metrics['relocation_bytes']}",
          f"remaining={metrics['equal_non_relocation_bytes']} rejected={len(body)}")
    return dict(**fde, source_offset=offset, symbol=symbol, codegen_units=units, instructions=count,
                target_body_sha256=sha(native), source_body_sha256=sha(body), callers=caller_sites,
                comparison=metrics, relocations=fields, dynamic_calls=dynamic, vector_helpers=strides,
                source_fde=source_fde.hex(), target_fde=target_fde.hex(), identical_lsda=lsda.hex(),
                one_bit_mutations_rejected=len(native))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    print("RE-011 #3918 Linux x86-64 node #115", SHA)
    img = X.load_image(expected=SHA)
    fdes = {r["start"]: r for r in X.eh_frame_records(img.blob, img.sections)[1]}
    # Resolve the two imports through their actual dynamic entries.
    elf = ELFFile(io.BytesIO(img.blob))
    for section, slot, name in [(".rela.dyn", 0x64DF508, "memcpy"), (".rela.plt", 0x64EE178, "_Unwind_Resume")]:
        table = elf.get_section_by_name(section)
        reloc, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
        check(elf.get_section(table["sh_link"]).get_symbol(reloc["r_info_sym"]).name == name, "external name")
    probe = build(out, 1, external=True)
    check(len(probe[1]) != 1816, "baseline changed")
    print("external header CGU=1 extent mismatch", len(probe[1]), "vs", 1816)
    records, blob = [], bytes()
    for units in TARGETS:
        item = build(out, units)
        check(build(out, units, repeat=True) == item, "two object builds differ")
        records.append(observe(img, fdes, units, item, len(blob)))
        blob += item[1]
    filenames = ["harness/Cargo.toml", "harness/Cargo.lock", "harness/src/main.rs"]
    info = dict(target_sha256=SHA, question="RE-011 #3918 builder sealed clone", records=records,
                baseline=dict(source="external-header", codegen_units=1, size=len(probe[1]),
                              sha256=sha(probe[1]), raw=probe[1].hex(), relocations=probe[2]),
                source_sha256={p: sha((HERE / p).read_bytes()) for p in filenames})
    for name, data in [("objects.bin", blob), ("records.json", (json.dumps(info, indent=2, sort_keys=True)+"\n").encode())]:
        if args.record:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, "stale " + name)
        print(name, sha(data))
    print("PASS")


if __name__ == "__main__":
    main()
