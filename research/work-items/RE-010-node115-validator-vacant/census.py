"""RE-010 #3924. Static register_validator vacant map insertion, node 115."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind

WINDOW_PREFIX = "node115-validator-vacant-"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3f1a200
SIZE = 213
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "--crate-type=lib",
         "-Ccodegen-units=16", "-Clto=off", "--emit=obj"]
CALLS = [(0x4a, "12insert_entry17h", 0x3705490), (0xae, "10insert_mut17h", 0x454d120)]
check = unwind.require


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(["rustc", "+1.95.0", *FLAGS, str(HERE / "entry.rs")], cwd=tmp, check=True)
        found = []
        definitions = set()
        for path in Path(tmp).glob("*.o"):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sec, off, size in obj.functions():
                definitions.update(names)
                if not any("5entry5store17h" in n for n in names):
                    continue
                section = elf.get_section(sec)
                check(off == 0 and size == section.data_size == SIZE, "store extent")
                rel = elf.get_section_by_name(".rela" + section.name)
                check(rel["sh_info"] == sec, "relocation ownership")
                syms = elf.get_section(rel["sh_link"])
                fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=r["r_addend"], symbol=syms.get_symbol(r["r_info_sym"]).name)
                          for r in rel.iter_relocations()]
                found.append((section.name, section.data(), fields, obj.frame(sec, off)))
        result, = found
        check(all(r["symbol"] in definitions for r in result[2]), "undefined operation")
        return result


def compare(raw, fields, target):
    check(len(raw) == len(target) == SIZE and len(fields) == len(CALLS), "coverage")
    for r, (i, symbol, dest) in zip(fields, CALLS):
        check((r["offset"], r["width"], r["kind"], r["addend"]) == (i, 4, 4, -4), "field")
        check(symbol in r["symbol"] and raw[i-1:i+4] == b"\xe8" + bytes(4), "call")
        check(START + i + 4 + struct.unpack_from("<i", target, i)[0] == dest, "redirect")
    stats = byte_progress.compare(raw, target, fields)
    check(stats["relocation_qualified"], "outside fields")
    return stats


def trace(image):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    paths = {}
    for va, length, checks in [
        (0x2c06da0, 1215, {0x31c: "call qword ptr [rip + 0x38e07a6]"}),
        (0x36c8a10, 2469, {
            0x819: "lea rdi, [rsp + 0x230]", 0x826: "call 0x3cc8af0",
            0x82b: "mov ax, 0x97", 0x82f: "cmp byte ptr [rsp + 0x230], 0",
            0x837: "jne 0x36c933b", 0x878: "mov edx, 1", 0x87d: "call 0x39013b0",
            0x8ae: "call 0x3bcbde0", 0x8b3: "lea rsi, [rsp + 0x238]",
            0x8cc: "movaps xmmword ptr [rsp + 0x40], xmm0",
            0x8d1: "movdqa xmmword ptr [rsp + 0x50], xmm1",
            0x8df: "movaps xmmword ptr [rsp + 0x60], xmm0",
            0x8e7: "mov dword ptr [rsp + 0x70], eax",
            0x8f4: "movdqu xmmword ptr [rsp + 0x74], xmm0",
            0x901: "mov dword ptr [rsp + 0x84], eax",
            0x908: "lea rdi, [rsp + 0x300]", 0x910: "lea rdx, [rsp + 0x40]",
            0x915: "call 0x3f1a200", 0x922: "call 0x3f1a830", 0x927: "mov ax, 0x1a2"}),
        (0x3f1a830, 102, {0x14: "add rax, 0x168", 0x40: "imul rax, rax, 0x68",
                         0x47: "add rax, 0x20"}),
        (0x3705490, 483, {0x63: "call 0x34f2b10"}),
        (0x454d120, 320, {0x12: "ja 0x454d22c", 0x71: "call 0x457be90",
                          0xa6: "call 0x457be90", 0xc2: "imul rax, r15, 0x68",
                          0x12d: "call 0x45367e0"}),
    ]:
        check(image.frame(va)["range"] == length, "xref extent")
        body = image.body(va, length)
        ins = {i.address-va: (i.mnemonic + " " + i.op_str, i.bytes.hex())
               for i in decoder.disasm(body, va)}
        for off, expected in checks.items():
            check(ins[off][0] == expected, hex(va + off))
        paths[hex(va)] = dict(size=length, sha256=sha(body),
                              sites={hex(va+i): ins[i] for i in checks})
    elf = ELFFile(io.BytesIO(image.data))
    slot = 0x2c06da0 + 0x31c + 6 + 0x38e07a6
    rel, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"] == slot]
    check((slot, rel["r_info_type"], rel["r_info_sym"], rel["r_addend"]) ==
          (0x64e7868, 8, 0, 0x36c8a10), "handler GOT")
    return paths


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    row, = records
    window = dict(id=WINDOW_PREFIX + format(START, "x"), label="Validator map vacant insertion",
                  component="foundation", target="node115", start=START, end=START+SIZE,
                  target_body_sha256=row["target_body_sha256"],
                  boundary_basis="Full #115 FDE, register_validator call, rustc symbol and frame",
                  source_kind="Independent Rust 1.95.0", evidence=census,
                  source=dict(path=bodies, encoding="binary", offset=0, length=SIZE,
                              body_sha256=row["source_body_sha256"]),
                  relocations=dict(path=census, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = unwind.load_target()
    check(sha(image.data) == DIGEST, "node")
    paths = trace(image)
    first = build()
    check(first == build(), "second build")
    section, raw, fields, frame = first
    want = image.frame(START)
    check(want["range"] == SIZE and unwind.cause(frame, want) == "equal", "frame")
    target = image.body(START, SIZE)
    stats = compare(raw, fields, target)
    for i in range(SIZE):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            compare(raw, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation at " + hex(i))
    for key in ("cie", "cfa"):
        bad = dict(want)
        bad[key] = bytes([want[key][0] ^ 1]) + want[key][1:]
        check(key in unwind.differences(frame, bad), "unwind control")
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    row = dict(start=START, end=START+SIZE, source_offset=0, section=section, source_body_sha256=sha(raw),
               target_body_sha256=sha(target), target_hex=target.hex(), relocations=fields,
               bindings=CALLS, compiled_frame=frame, target_frame=want, comparison=stats)
    doc = dict(target_sha256=DIGEST, rust=rust, flags=FLAGS, paths=paths,
               source_sha256=sha((HERE/"entry.rs").read_bytes()), records=[row])
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True)+"\n").encode()),
                       ("bodies.bin", raw)]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print(HERE.name, DIGEST, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    print("two identical builds", hex(START), hex(START+SIZE), stats)
    print("wrapper GOT and", sum(len(p["sites"]) for p in paths.values()), "instructions checked")
    print("213 mutations rejected, equal frames, two unwind mutations rejected")


if __name__ == "__main__":
    main()
