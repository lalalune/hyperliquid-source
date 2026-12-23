"""Static #115 secp256k1-sys callback unwind and allocator differential."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tarfile
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
R = runpy.run_path(str(BASE / "RE-002-node115-secp-rust-callbacks/rebuild.py"))
C = R["C"]
ROOT = C["ROOT"]
check, read, digest = C["require"], C["read"], C["digest"]
PREFIX = C["PREFIX"]["0.11.0"]
NAMES = [PREFIX + s for s in ("context_create", "context_destroy",
                             "default_error_callback_fn", "default_illegal_callback_fn")]
HARNESS = BASE / "RE-002-node115-secp256k1-error-display/harness"


def differences(a, b):
    check(len(a) == len(b), "length mismatch")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def relocs(obj, section):
    syms = obj.get_section_by_name(".symtab")
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        check(sym["st_value"] == 0, "unexpected symbol offset")
        yield (r["r_offset"], r["r_info_type"], r["r_addend"],
               sym.name or obj.get_section(sym["st_shndx"]).name)


def compile_pair(tmp):
    folder = tmp / "probe"
    shutil.copytree(HARNESS, folder)
    main = folder / "src/main.rs"
    builds = []
    for allocator in ("_rjem_sdallocx", "free"):
        if allocator == "free":
            lines = main.read_text().splitlines(keepends=True)
            check(lines[0].strip() == "#[global_allocator]" and "Jemalloc" in lines[1],
                  "allocator declaration changed")
            main.write_text("".join(lines[2:]))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--locked", "--offline",
                        "--release", "-j2", "--target-dir", tmp / "build", "--",
                        "-Csave-temps"], cwd=folder, check=True)
        path, = (tmp / "build/release/deps").glob("app-*.secp256k1_sys-*.o")
        obj = ELFFile(BytesIO(path.read_bytes()))
        path.unlink()  # require fresh output on the second link
        tables = [s for s in obj.iter_sections() if s.name.startswith(".gcc_except_table.")]
        check([s.name for s in tables] == [".gcc_except_table." + n for n in NAMES]
              and all(s["sh_size"] == 16 and s["sh_addralign"] == 4 for s in tables),
              "exception table order")
        block = b"".join(s.data() for s in tables)
        destroy = ".text." + NAMES[1]
        edge, = [r for r in relocs(obj, destroy) if r[3] == allocator]
        check(edge[1:3] == (9, -4), "deallocation relocation")
        code = obj.get_section_by_name(destroy).data()
        start, count, pad = block[21:24]
        check(block[16:21] == bytes.fromhex("ff9b090104") and edge[0] + 4 == start
              and code[start-6:start] == bytes.fromhex("ff2500000000")
              and code[start+count:pad] == b"\x0f\x0b" and code[pad:] == bytes.fromhex("ff1500000000")
              and any(r[0] == pad+2 and r[3].endswith("19panic_cannot_unwind")
                      for r in relocs(obj, destroy)), "destroy table vs object")
        print("destroy", allocator, "GOTPCREL", hex(edge[0]), "-4",
              obj.get_section_by_name(destroy).data().hex())
        print("destroy relocations", list(relocs(obj, destroy)))
        print("LSDA", block.hex())
        builds.append((obj, block))
    return builds


def check_site(table, body, va, got):
    # The single ULEB row here has four one-byte values. Action 1 is -1,0.
    check(table[:5] == bytes.fromhex("ff9b090104") and
          table[8:] == bytes.fromhex("017f000000000000"), "action record")
    start, size, pad = table[5:8]
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = list(cs.disasm(body, va))
    check(sum(i.size for i in ins) == len(body), "decode")
    boundaries = {i.address - va for i in ins}
    check({start, start + size, pad} <= boundaries, "call-site boundaries")
    for i in ins:
        if i.mnemonic.startswith("j"):
            check(i.operands[0].imm - va in boundaries, "branch target")
    calls = [i for i in ins if i.mnemonic == "call"]
    check(len(calls) == 3 and calls[-1].address - va == pad and
          all(start <= i.address - va <= start + size - i.size for i in calls[:2])
          and pad >= start + size, "landing pad")
    for i, suffix in zip(calls, ("9panic_fmt", "24panic_const_add_overflow",
                                 "19panic_cannot_unwind")):
        binding, = [b for n, b in got.items() if n.endswith(suffix)]
        check(i.bytes[:2] == b"\xff\x15" and
              i.address + i.size + i.disp == binding["slot"], "panic edge")
        print(hex(i.address), suffix, hex(binding["slot"]), hex(binding["target"]))


def verify(tmp):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == C["TARGET"], "target")
    print("node115", digest(image))
    node = ELFFile(BytesIO(image))
    text, ro, relro, eh, exc = [node.get_section_by_name(n) for n in
                              (".text", ".rodata", ".data.rel.ro", ".eh_frame", ".gcc_except_table")]
    slots = C["relative"](node)
    got = R["got_bindings"](node, slots)
    _, rows = C["eh_frame_records"](image)
    frames = {r["start"]: r for r in rows}
    # First following registered serde drop is outside both sys copies.
    peer = frames[0x5c4e620]
    context = R["CONTEXTS"]["0.11.0"]
    entries = [slots[context + k] for k in (0xb8, 0xa8)]
    print("context", hex(context), "callbacks", *map(hex, entries))
    crate, = (Path.home() / ".cargo/registry/cache").glob("*/secp256k1-sys-0.11.0.crate")
    check(digest(crate.read_bytes()) == C["ARCHIVES"]["0.11.0"], "archive")
    with tarfile.open(crate) as archive:
        archive.extractall(tmp, filter="data")
    src = tmp / "secp256k1-sys-0.11.0"
    print("archive", digest(crate.read_bytes()), json.loads((src / ".cargo_vcs_info.json").read_text()))
    wrappers, _ = R["build_rust"](src, "0.11.0", ro, tmp)
    display = entries[0] - 32
    helper, linked, _, edges = R["place"](wrappers, R["formatter"](wrappers), display,
                                          display, got, slots, ro, relro)
    check(read(text, display, len(helper)) == linked and
          frames[display]["end"] == display + len(helper), "Display")
    print("Display", hex(display), helper.hex(), edges)
    (obj, block), (_, control) = compile_pair(tmp)
    base = peer["lsda"] - len(block)
    hits = C["occurrences"](exc, block, 4)
    actual = read(exc, base, len(block))
    print("LSDA hits", list(map(hex, hits)), "peer", hex(peer["lsda"]),
          "predicted", hex(base), "raw", actual.hex())
    print("control differences", differences(control, actual))
    check(len(hits) == 2 and actual == block and differences(control, actual) == [21, 23]
          and not C["occurrences"](exc, control, 4), "allocator differential")
    refs = [r["start"] for r in rows if r["lsda"] and base <= r["lsda"] < base + len(block)]
    check(sorted(refs) == entries, "unexpected LSDA references")
    print("FDE references", list(map(hex, refs)))
    raw = obj.get_section_by_name(".eh_frame").data()
    fields = list(relocs(obj, ".eh_frame"))
    print("object .eh_frame", raw.hex(), "PC32", fields)
    check(all(k == 2 and a == 0 for _, k, a, _ in fields), "PC32")
    offsets = {name: off for off, _, _, name in fields}
    # Recreate the shared CIE with a separately registered personality.
    std = json.loads((BASE / "RE-002-node115-std-vtable-link/linked-comparison.json").read_text())
    record, = [r for r in std["records"] if r["source_symbol"] == "rust_eh_personality"]
    personality = int(record["id"].split("-")[-1], 16)
    check(digest(read(text, personality, record["length"])) == record["sha256"], "personality")
    slot, = [s for s, v in slots.items() if v == personality]
    check(list(relocs(obj, ".data.DW.ref.rust_eh_personality")) ==
          [(0, 1, 0, "rust_eh_personality")], "personality relocation")
    cie = peer["cie"]
    pos = offsets["DW.ref.rust_eh_personality"] - 19
    shared = bytearray(raw[pos:pos+32])
    struct.pack_into("<i", shared, 19, slot - (cie + 19))
    check(shared == read(eh, cie, 32), "shared CIE")
    print("shared CIE", hex(cie), shared.hex(), "slot", hex(slot), "personality", hex(personality))
    sizes = []
    for name in NAMES[2:]:
        off = offsets[".text." + name] - 8
        sizes.append(4 + struct.unpack_from("<I", raw, off)[0])
    fva = peer["fde"] - sum(sizes)
    for j, (name, va, length) in enumerate(zip(NAMES[2:], entries, sizes)):
        section = ".text." + name
        source, formed, _, bindings = R["place"](wrappers, section, va, entries[0] - 32,
                                                 got, slots, ro, relro)
        body = read(text, va, len(source))
        check(formed == body and source == obj.get_section_by_name(section).data(), "callback")
        print(name, source.hex(), "raw differences", differences(source, body))
        print("bindings", bindings)
        off = offsets[section] - 8
        lsda = base + (j + 2) * 16
        check(offsets[".gcc_except_table." + name] == off + 17 and length == 24
              and off - struct.unpack_from("<I", raw, off+4)[0] + 4 == pos, "FDE input")
        original = raw[off:off+length]
        placed = bytearray(original)
        struct.pack_into("<Ii", placed, 4, fva + 4 - cie, va - (fva + 8))
        struct.pack_into("<i", placed, 17, lsda - (fva + 17))
        target = read(eh, fva, length)
        print("FDE", hex(fva), "LSDA", hex(lsda), target.hex(),
              "raw differences", differences(original, target))
        frame = frames[va]
        check(placed == target and (frame["fde"], frame["cie"], frame["lsda"], frame["end"])
              == (fva, cie, lsda, va + len(body)), "placed FDE")
        table = read(exc, lsda, 16)
        check_site(table, body, va, got)
        corrupt = bytearray(table)
        corrupt[7] += 1
        try:
            check_site(corrupt, body, va, got)
        except ValueError as error:
            check(str(error) == "call-site boundaries", "wrong rejection")
            print("rejected landing pad +1", error)
        else:
            raise ValueError("accepted corrupt LSDA")
        fva += length
    print("PASS LSDA 64/64 FDE 48/48 shared CIE 32/32 callbacks 240/240")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        verify(Path(tmp))
