"""Static secp256k1-sys 0.10.0 exception boundary replay. Run from repo root."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tarfile
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP

PACKET = Path(__file__).resolve().parent
PRIOR = PACKET.parent / "RE-002-node115-secp-rust-callbacks"
R = runpy.run_path(str(PRIOR / "rebuild.py"))
C = R["C"]
check, digest, read = C["require"], C["digest"], C["read"]
VERSION = "0.10.0"
CRATE = "secp256k1-sys-" + VERSION
PREFIX = C["PREFIX"][VERSION]
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def diff(a, b):
    check(len(a) == len(b), "extent")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def frame_check(raw, target, fde, cie, entry, lsda):
    # Compare scalar equations; leave both records intact.
    check(len(raw) == 24 and raw[8:12] == raw[17:21] == bytes(4), "object FDE")
    check(raw[:4] == target[:4] and raw[12:17] == target[12:17]
          and raw[21:] == target[21:] == bytes.fromhex("440e30"), "CFA or range")
    check(fde + 4 - int.from_bytes(target[4:8], "little") == cie, "CIE backlink")
    for offset, expected in [(8, entry), (17, lsda)]:
        check(fde + offset + struct.unpack_from("<i", target, offset)[0] == expected,
              f"PC32 at +{offset}")


def edges(table, body, entry, got):
    # This emitter uses one single-byte ULEB call-site row and a negative
    # exception-specification filter with an empty allowed-type list.
    check(len(table) == 16 and table[:5] == bytes.fromhex("ff9b090104")
          and max(table[5:8]) < 128 and table[8:] == bytes.fromhex("017f000000000000"),
          "LSDA encoding")
    start, size, pad = table[5:8]
    ins = {i.address-entry: i for i in MD.disasm(body, entry)}
    check(sum(i.size for i in ins.values()) == len(body), "decode")
    check(start in ins and ins[start+size].mnemonic == "ud2", "protected interval")
    calls = [off for off, i in ins.items() if i.mnemonic == "call"]
    check(len(calls) == 3 and calls[-1] == pad and pad == start+size+2, "landing pad")
    check(all(start <= o and o+ins[o].size <= start+size for o in calls[:2]), "call range")
    result = []
    for off, suffix in zip(calls, ("9panic_fmt", "24panic_const_add_overflow",
                                   "19panic_cannot_unwind"), strict=True):
        i = ins[off]
        mem = i.operands[0].mem
        binding, = [v for k, v in got.items() if k.endswith(suffix)]
        check(mem.base == X86_REG_RIP and i.address+i.size+mem.disp == binding["slot"],
              "helper binding")
        result.append(f"+{off:#x}->{binding['slot']:#x}->{binding['target']:#x} {suffix}")
    return f"protected +{start:#x}..+{start+size:#x} pad +{pad:#x}", result


def reject(fn, why, *args):
    try:
        fn(*args)
    except ValueError as exc:
        check(str(exc) == why, "wrong rejection")
        print("rejected", why)
        return
    raise ValueError("accepted corruption")


def replay(cache, tmp):
    node = C["elf"](Path("artifacts/node/115/hl-node"))
    image = node.stream.getvalue()
    check(digest(image) == C["TARGET"], "target")
    pin = json.loads((PACKET.parent / "RE-002-node115-vendor-inventory/archive-checksums.json")
                     .read_bytes())[CRATE]
    archive = cache / (CRATE + ".crate")
    check(digest(archive.read_bytes()) == pin == C["ARCHIVES"][VERSION], "archive")
    print("node115", digest(image), CRATE, pin)
    with tarfile.open(archive) as tar:
        tar.extractall(tmp, filter="data")
    root = tmp / CRATE
    check((root / "LICENSE").read_bytes() == (PRIOR / "CC0-1.0").read_bytes(), "license")
    text, ro, relro, eh, tables = [node.get_section_by_name(s) for s in
                                   (".text", ".rodata", ".data.rel.ro", ".eh_frame",
                                    ".gcc_except_table")]
    slots = C["relative"](node)
    got = R["got_bindings"](node, slots)
    src = root / "depend/secp256k1"
    subprocess.run(["gcc", *C["FLAGS"], "-U_FORTIFY_SOURCE", "-c", "src/secp256k1.c",
                    "-o", tmp / "ctx.o"], cwd=src, check=True)
    ctx = R["CONTEXTS"][VERSION]
    callbacks = R["wrapper_addresses"](ctx, PREFIX, C["elf"](tmp / "ctx.o"), relro, slots)
    obj, _ = R["build_rust"](root, VERSION, ro, tmp)
    records = {r["symbol"]: r for r in json.loads((PRIOR / "linked-comparison.json")
                                                 .read_bytes())["records"]}
    _, frames = C["eh_frame_records"](image)
    frames = {r["start"]: r for r in frames}
    peer = frames[0x5c4e240]
    # Neighbor's omitted LPStart/type table and single-byte size delimit its end.
    head = read(tables, peer["lsda"], 4)
    check(head[:3] == b"\xff\xff\x01" and head[3] < 128, "peer LSDA")
    pos = peer["lsda"] + 4 + head[3]
    print(f"peer {peer['start']:#x} CIE {peer['cie']:#x} LSDA {peer['lsda']:#x} {head.hex()}")
    sections = [s for s in obj.iter_sections() if s.name.startswith(".gcc_except_table.")]
    names = [s.name.removeprefix(".gcc_except_table.") for s in sections]
    check(names == [PREFIX+x for x in ("context_create", "context_destroy",
                                       "default_error_callback_fn", "default_illegal_callback_fn")],
          "LSDA order")
    syms = obj.get_section_by_name(".symtab")
    reloc = {}
    for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        check(r["r_info_type"] == 2 and r["r_addend"] == sym["st_value"] == 0, "PC32")
        reloc[r["r_offset"]] = sym.name or obj.get_section(sym["st_shndx"]).name
    data = obj.get_section_by_name(".eh_frame").data()
    # Use the preceding FDE's CIE and the independently indexed personality.
    census = PACKET.parent / "RE-002-node115-std-census/census.json"
    pers, = [r for r in json.loads(census.read_bytes())["records"]
             if r["symbol"] == "rust_eh_personality"]
    va = pers["start"]
    check(digest(read(text, va, pers["end"]-va)) == pers["target_body_sha256"], "personality")
    slot, = [k for k, v in slots.items() if v == va]
    ptr, = [k for k, v in reloc.items() if v == "DW.ref.rust_eh_personality"]
    ref, = obj.get_section_by_name(".rela.data.DW.ref.rust_eh_personality").iter_relocations()
    check(ref["r_info_type"] == 1 and ref["r_offset"] == ref["r_addend"] == 0 and
          syms.get_symbol(ref["r_info_sym"]).name == pers["symbol"], "personality reference")
    cie_off = ptr - 19
    cie = data[cie_off:cie_off+32]
    shared = read(eh, peer["cie"], 32)
    check(cie[:19] == shared[:19] and cie[23:] == shared[23:] and cie[19:23] == bytes(4)
          and peer["cie"]+19+struct.unpack_from("<i", shared, 19)[0] == slot, "shared CIE")
    print("shared CIE", cie.hex(), shared.hex(), "diff", diff(cie, shared))
    print(f"+19 PC32 A=0 DW.ref {slot:#x} +0 R_X86_64_64 A=0 rust_eh_personality {va:#x}")
    next_fde = peer["fde"] + 4 + int.from_bytes(read(eh, peer["fde"], 4), "little")
    for name, section in zip(names, sections, strict=True):
        pos = (pos + 3) & ~3
        lsda = pos
        raw = section.data()
        check(section["sh_addralign"] == 4 and len(raw) == 16, "table shape")
        pos += len(raw)
        actual = read(tables, lsda, len(raw))
        print(name, hex(lsda), raw.hex(), actual.hex(), "diff", diff(raw, actual))
        if name not in callbacks:
            expected = [] if name.endswith("_create") else [5, 7]
            check(diff(raw, actual) == expected, "neighbor comparison drift")
            continue
        entry = callbacks[name]
        rec = records[name]
        frame = frames[entry]
        fde = next_fde
        check(frame["fde"] == fde, "adjacent FDE")
        next_fde += 24
        code = obj.get_section_by_name(".text."+name).data()
        body = read(text, entry, frame["end"]-entry)
        check(rec["start"] == entry and digest(body) == rec["sha256"]
              and digest(code) == rec["unlinked_sha256"], "previous callback")
        print(f"context {ctx:#x} -> {entry:#x} object {code.hex()} raw_diff {len(diff(code, body))}")
        rels = obj.get_section_by_name(".rela.text."+name).iter_relocations()
        for r, field in zip(rels, rec["fields"], strict=True):
            off = r["r_offset"]
            check((off, r["r_info_type"], r["r_addend"]) ==
                  (field["offset"], field["kind"], field["addend"]), "text relocation")
            check(struct.unpack_from("<i", body, off)[0] == field["destination"]
                  + field["addend"] - entry - off, "prior field")
            print(f" +{off:#x} type={field['kind']} A={field['addend']} {field['name']} {field['destination']:#x}")
        off, = [k-8 for k, v in reloc.items() if v == ".text."+name]
        check(reloc[off+17] == section.name, "LSDA symbol")
        source = data[off:off+24]
        check(off+4-int.from_bytes(source[4:8], "little") == cie_off, "source CIE")
        target = read(eh, fde, 24)
        print(f"FDE {fde:#x} obj+{off:#x} PC32 A=0 +8 .text.{name} +17 {section.name}")
        print(source.hex(), target.hex(), "diff", diff(source, target))
        frame_check(source, target, fde, peer["cie"], entry, lsda)
        check(raw == actual and len(body) == 120, "table or text size")
        span, calls = edges(actual, body, entry, got)
        print(span, *calls, sep="\n ")
        bad = bytearray(actual)
        bad[7] ^= 1
        reject(edges, "landing pad", bad, body, entry, got)
        bad = bytearray(target)
        bad[17] ^= 16
        reject(frame_check, "PC32 at +17", source, bad, fde, peer["cie"], entry, lsda)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as temp:
        replay(Path(sys.argv[1]), Path(temp))
