"""Offline RE-009 checkpoint constructor comparison for node 115."""
import difflib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items").resolve()
sys.path.insert(0, str(WORK / "RE-009-node115-abci-checkpoint-execution"))
from verify import Target, operands, require, sha, SHA

HARNESS = WORK / "RE-010-node115-l1-shared-hash-byte-matches/harness"
SPECS = [
    ("accounts", 0x3c27f30, 0x38c2867, 0x3d4acf0, 0x3cf05f0),
    ("storage", 0x3c28210, 0x38c28c8, 0x3d4a640, 0x3cf2520),
    ("contracts", 0x3c284f0, 0x38c2899, 0x3d4b410, 0x3cf0290),
]
FLAGS = """rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu
-Ccodegen-units=2 -Clto=thin -Csave-temps -Cllvm-args=-threads=4
-Clink-arg=-Wl,--unresolved-symbols=ignore-all -O -Coverflow-checks=true
-Cllvm-args=-simplifycfg-sink-common=false""".split()


def build(where, deps):
    where.mkdir()
    shutil.copyfile(HERE / "probe.rs", where / "probe.rs")
    lib, = deps.glob("libblake3-*.rlib")
    subprocess.run(FLAGS + ["-L", f"dependency={deps}", "--extern", f"blake3={lib}", "probe.rs"],
                   cwd=where, check=True)
    found = []
    for obj in where.glob("probe.probe.*rcgu.o"):
        with obj.open("rb") as f:
            elf = ELFFile(f)
            section = elf.get_section_by_name(".text.load")
            if section is None:
                continue
            symbols = elf.get_section_by_name(".symtab")
            sym, = symbols.get_symbol_by_name("load")
            require(elf["e_type"] == "ET_REL" and sym["st_info"]["type"] == "STT_FUNC"
                    and sym["st_value"] == 0 and sym["st_size"] == section.data_size
                    and elf.get_section(sym["st_shndx"]).name == section.name, "symbol bounds")
            refs = []
            for r in elf.get_section_by_name(".rela.text.load").iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                name = sym.name or elf.get_section(sym["st_shndx"]).name
                refs.append([r["r_offset"], r["r_info_type"], r["r_addend"], name])
            lsda = elf.get_section_by_name(".gcc_except_table.load").data()
            off, = [r["r_offset"] - 8 for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                    if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == elf.get_section_index(".text.load")
                    and r["r_info_type"] == 2 and r["r_addend"] == 0]
            frame = elf.get_section_by_name(".eh_frame").data()[off:]
            fde = frame[:4 + int.from_bytes(frame[:4], "little")]
            found.append((section.data(), refs, lsda, fde))
    result, = found
    return result


def fields(t, va, body):
    return operands(t.disassemble(va, body), va, va + len(body))


def roles(scan, drop):
    force = [0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278, 0x64df9f0]
    return [0x64f01d8, 0x64df508, 0x5c842e0, 0x64df750, scan, 0x64f01d8,
            0x64df488, 0x457ae0, 0x457af0, 0x64df510, 0x64df518, 0x5c842e0,
            0x5c84210, 0x64df508] + force * 3 + [drop, 0x63f0a50, 0x64df4c0]


def symbolic(insns, refs, va):
    # Summarize differences for diagnosis only. Keep every raw byte separately.
    sites = {i.address: n for n, i in enumerate(insns)}
    for i in insns:
        if i.address - va in refs:
            yield (i.mnemonic + " " + i.op_str.split("[rip")[0].split("0x")[0] + refs[i.address-va]).rstrip()
        elif i.mnemonic.startswith("j"):
            yield i.mnemonic + " -> instruction " + str(sites[i.operands[0].imm])
        else:
            yield (i.mnemonic + " " + i.op_str).rstrip()


def unwind_map(t, data, code, cleanup):
    # This packet covers the observed ULEB128 call-site encoding only.
    require(len(data) == 68 and data[:5] == bytes.fromhex("ff9b3d0136"), "LSDA header")
    pos = 5

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 21, 7):
            require(pos < 59, "truncated call site")
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("unexpected ULEB128")

    entries = []
    while pos < 59:
        start, width, pad, action = [uleb() for _ in range(4)]
        require(start + width <= len(code) and pad < len(code), "call-site bounds")
        entries.append((start, start + width, pad, action))
    require(len(entries) == 10 and data[59:] == bytes.fromhex("7f0000000000000000"), "actions")
    result = []
    for i in t.disassemble(0, code):
        if i.mnemonic == "call":
            row, = [r for r in entries if r[0] <= i.address < r[1]]
            pad, action = row[2:]
            require(not pad or pad - cleanup in (-2, 0, 19), "landing pad")
            result.append((None if not pad else pad - cleanup, action))
    require(code[cleanup-2:cleanup] == b"\xeb\x00" and code[cleanup:cleanup+3] == b"\x48\x89\xc3",
            "cleanup entry")
    return entries, result


def compare(t, src, rel, lsda, fde):
    require(len(src) == 718 and len(rel) == 32, "unexpected source extent or fields")
    src_ins = t.disassemble(0, src)
    src_names = {}
    names = ["MODE", "memcpy", "Timespec3now", "memset", "scan", "MODE", "Platform6detect",
             "anon.", "anon.", "Hasher6update", "Hasher8finalize", "Timespec3now",
             "sub_timespec", "memcpy"] + ["MODE", "MODE", "rel.ro", "rel.ro", "Once4call"]*3 + [
             "Context", "_Unwind_Resume", "panic_in_cleanup"]
    for n, (off, kind, addend, name) in enumerate(rel):
        inst, = [i for i in src_ins if i.address + i.size == off + 4]
        require(src[off:off+4] == bytes(4) and names[n] in name, name)
        require(addend == (20 if n in (0, 5, 15, 20, 25) else 12 if n == 8 else -4), name)
        require(kind == (4 if inst.mnemonic == "call" and "[rip" not in inst.op_str
                         else 9 if inst.mnemonic == "call" or name == "memcpy" else 2), name)
        src_names[inst.address] = f"ref{n}"
    caller = fields(t, 0x38c2690, t.body(0x38c2690))
    source_table, source_map = unwind_map(t, lsda, src, len(src)-25)
    out = []
    for label, va, call, scan, drop in SPECS:
        b = t.body(va)
        require(len(b) == 736 and any(i.address == call and i.mnemonic == "call" and d == va
                                     for i, d in caller.values()), label)
        refs = fields(t, va, b)
        expected = roles(scan, drop)
        require([d for _, d in refs.values()] == expected, label)
        target_names = {i.address-va: f"ref{n}" for n, (i, _) in enumerate(refs.values())}
        diff = list(difflib.unified_diff(list(symbolic(t.disassemble(va, b), target_names, va)),
                                         list(symbolic(src_ins, src_names, 0)), "target", "probe", n=1, lineterm=""))
        require(diff and src != b, "unexpected match")
        if not out:
            print("\n".join(diff))
        # Verify the batch bound and checksum length in both builds at their real instruction offsets.
        for offset, limit in [(0xa4, 1_000_000), (0x16a, 2048)]:
            mov = b"\xba" + struct.pack("<I", limit)
            require(b[offset:offset+5] == src[offset:offset+5] == mov, "bound")
            altered = bytearray(b)
            altered[offset+1] ^= 1
            require(altered[offset:offset+5] != mov, "bound control")
        for off in refs:
            altered = bytearray(b)
            altered[off] ^= 1
            require([d for _, d in fields(t, va, bytes(altered)).values()] != expected, "field control")
        print(label, hex(va), hex(va+len(b)), "caller", hex(call), "scan", hex(scan),
              "cleanup", hex(drop), sha(b), "32 destination and two length mutations rejected")
        frame = t.fdes[va]
        native_fde = t.read(frame["fde"], 4 + int.from_bytes(t.read(frame["fde"], 4), "little"))
        for raw, size in [(native_fde, len(b)), (fde, len(src))]:
            require(raw[12:17] == struct.pack("<IB", size, 4), "frame range and augmentation")
        print("CFI instructions equal", native_fde[21:].rstrip(b"\0") == fde[21:].rstrip(b"\0"))
        data = t.read(frame["lsda"], 68)
        table, mapping = unwind_map(t, data, b, len(b)-25)
        require(mapping == source_map and data != lsda, "call-site map")
        print("LSDA by call order", mapping)
        out.append(dict(target_fde=native_fde.hex(), target_lsda=data.hex(), call_sites=table, label=label, caller=call, frame=t.fdes[va], target_sha256=sha(b),
                        fields=[[off, i.address, d, t.relative.get(d)] for off, (i, d) in refs.items()],
                        diagnostic_diff=diff))
    return dict(node115=SHA, probe=sha((HERE/"probe.rs").read_bytes()), source_hex=src.hex(),
                source_sha256=sha(src), source_fde=fde.hex(), source_lsda=lsda.hex(), source_call_sites=source_table, object_relocations=rel, rows=out)


def main():
    t = Target()
    print("RE-009 #3923 node #115", SHA)
    print(" ".join(FLAGS))
    require(t.relative[0x64f01c0] == 0x1568de0 and t.relative[0x63fe268] == 0x1568980, "Once")
    require(t.read(0x63fe250, 24) == struct.pack("<QQQ", 0, 8, 8), "vtable")
    require(t.read(0x63fe280, 16) == struct.pack("<QII", 76, 219, 20)
            and t.read(t.relative[0x63fe278], 76).endswith(b"/library/std/src/sync/once.rs"), "Location")
    for slot, dest in [(0x64df9f0, 0x5c87d50), (0x64df488, 0x160bee0), (0x64df510, 0x160b3a0),
                       (0x64df518, 0x160bcd0), (0x64df4c0, 0x1680cab)]:
        require(t.relative[slot] == dest, hex(slot))
    print("IV", t.read(0x457ae0, 32).hex())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", HARNESS/"Cargo.toml",
                        "--target-dir", root/"deps", "--release", "--offline", "--locked",
                        "-j3", "-p", "blake3"], check=True)
        deps = root/"deps/release/deps"
        result = build(root/"a", deps)
        require(result == build(root/"b", deps), "unstable probe")
        print("two identical sections, relocations and LSDA", len(result[0]), sha(result[0]))
        record = compare(t, *result)
    data = json.dumps(record, indent=2) + "\n"
    path = HERE/"records.json"
    if sys.argv[1:] == ["--record"]:
        path.write_text(data, encoding="utf-8")
    require(data == path.read_text(encoding="utf-8"), "record drift")
    print("3 extent mismatches, no registration", sha(data.encode()))


if __name__ == "__main__":
    main()
