"""Offline #115 Rust allocator dispatch. Compare relocations without editing code."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from subprocess import check_call, check_output
from tempfile import TemporaryDirectory
import json
import platform
import tomllib

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LINK = HERE.parent / "RE-002-node115-jemalloc-source-link"
REG = ROOT / "research/byte-windows/foundation-alt-indexmap-dupkey-wave1.json"
STARTS = {"allocate": 0x15cebb0, "release": 0x15cebe0, "resize": 0x15cec00}
RUST = ["rustc", "+1.95.0"]
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def read_va(elf, addr, size):
    offset, = elf.address_offsets(addr, size)
    elf.stream.seek(offset)
    data = elf.stream.read(size)
    require(len(data) == size, "short read")
    return data


def native_slots(node):
    raw = (LINK / "linked-comparison.json").read_bytes()
    require(digest(raw) == "9ddce9dd765b12be5022ce8f018349e0a49fc6a9a907956143dac467c640fbf0",
            "native placement evidence")
    link = json.loads(raw)
    require(link["target_sha256"] == DIGEST, "native target")
    lock = (HERE.parent / "RE-002-node115-native-libs-wave2-census" /
            "jemalloc061-stats-prof/Cargo.lock").read_bytes()
    require(digest(lock) == link["lock_sha256"], "native lock")
    package, = [pkg for pkg in tomllib.loads(lock.decode())["package"]
                if pkg["name"] == "tikv-jemalloc-sys"]
    version = package["version"].split("+")[1].encode()
    ro = node.get_section_by_name(".rodata")
    require(ro.data().count(version) == 1 and
            ro["sh_offset"] + ro.data().index(version) == 0x95e058, "version string")
    require(read_va(node, 0x95e057, len(version)+2) == b"\0" + version + b"\0", "delimiters")
    print("version delimiter=0x95e057 first digit=0x95e058")
    print("source hypothesis", package["version"], package["checksum"])
    code = (LINK / "linked-code.bin").read_bytes()
    refs = 0
    for record in link["records"]:
        build = record["builds"][0]
        for off, kind, label, dest, add in build["fields"]:
            if dest == 0x95e058 and kind == 2:
                place = record["start"] + off
                field = read_va(node, place, 4)
                require(field == pack("<i", dest + add - place), "version PC32")
                print(f"{build['symbol']} {place:#x} PC32 {label}{add} {field.hex()}")
                refs += 1
    require(refs == 2, "version xrefs")
    got = node.get_section_by_name(".got")
    rels = {}
    for rel in node.get_section_by_name(".rela.dyn").iter_relocations():
        va = rel["r_offset"]
        if got["sh_addr"] <= va <= got["sh_addr"] + got.data_size - 8:
            require(va not in rels, "duplicate GOT relocation")
            rels[va] = rel
    slots = {}
    for r in link["records"]:
        symbol = r["builds"][0]["symbol"]
        if symbol not in link["roots"] or symbol in {
                "_rjem_calloc", "_rjem_mallctl", "_rjem_mallctlnametomib",
                "_rjem_mallctlbymib", "_rjem_malloc_stats_print"}:
            continue
        start, off = r["start"], r["offset"]
        size = r["end"] - start
        body = code[off:off + size]
        require(digest(body) == r["sha256"] and body == read_va(node, start, size),
                "native source bytes")
        slot, = [va for va, rel in rels.items() if rel["r_info_type"] == 8
                 and rel["r_info_sym"] == 0 and rel["r_addend"] == start]
        require(slot % 8 == 0 and symbol not in slots, "slot ambiguity")
        slots[symbol] = slot
        print(f"{symbol} GOT {slot:#x} RELATIVE {start:#x} size={size} sha256={digest(body)}")
    return slots


def check_cfg(data, base, fields):
    ins = {i.address: i for i in decoder.disasm(data, base)}
    require(sum(i.size for i in ins.values()) == len(data), "decode")
    todo, seen, branches, tails = [base], set(), [], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == "jmp":
            require(i.bytes[:2] == b"\xff\x25" and i.size == 6, "tail form")
            tails.add(pc + 2 - base)
        else:
            if i.group(cs.CS_GRP_JUMP):
                require(i.mnemonic in ("je", "jne"), "conditional")
                dest = i.operands[0].imm
                todo.append(dest)
                branches.append(f"{pc:#x}->{dest:#x}")
            todo.append(pc + i.size)
    require(seen == ins.keys() and tails == fields, "CFG")
    print("conditional", *branches, "tails", len(tails))


def compare(data, raw, expected):
    require(len(data) == len(raw), "extent")
    cursor = 0
    for off, field in sorted(expected.items()):
        require(data[cursor:off] == raw[cursor:off], "instruction")
        require(data[off:off+4] == field, "GOT displacement")
        cursor = off + 4
    require(data[cursor:] == raw[cursor:], "instruction")


def unwind(node, obj, name, start, size):
    hdr = node.get_section_by_name(".eh_frame_hdr")
    h = hdr.data()
    require(h[:4] == bytes.fromhex("011b033b"), "header encoding")
    entry, = [hdr["sh_addr"] + f for a, f in
              (unpack_from("<ii", h, i) for i in range(12, len(h), 8))
              if hdr["sh_addr"] + a == start]
    eh = obj.get_section_by_name(".eh_frame").data()
    reloc, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
              if obj.get_section(obj.get_section_by_name(".symtab").get_symbol(
                  r["r_info_sym"])["st_shndx"]).name == ".text." + name]
    p = reloc["r_offset"]
    require(reloc["r_info_type"] == 2 and reloc["r_addend"] == 0, "FDE relocation")
    length, back = unpack_from("<II", eh, p-8)
    require(back == p-4 and eh[p:p+8] == pack("<II", 0, size)
            and eh[p+8:p+length-4] == bytes(length-12), "object CFI")
    cie = node.get_section_by_name(".eh_frame")["sh_addr"]
    require(eh[:24] == read_va(node, cie, 24), "CIE")
    target = read_va(node, entry, 20)
    require(target == pack("<IIiII", 16, entry+4-cie, start-entry-8, size, 0), "FDE")
    print(f"eh_frame+{p:#x} PC32 .text.{name}+0 object_length={length} target={entry:#x} {target.hex()}")


def verify(node, obj):
    slots = native_slots(node)
    rows = json.loads(REG.read_bytes())["windows"]
    print("object .eh_frame", obj.get_section_by_name(".eh_frame").data().hex())
    for name, start in STARTS.items():
        row, = [r for r in rows if r["id"] == f"node115-alt-dupkey-w1-{start:x}"]
        raw = obj.get_section_by_name(".text." + name).data()
        size = len(raw)
        src = row["source"]
        off = src["offset"]
        prior = (ROOT / src["path"]).read_bytes()[off:off+src["length"]]
        require(raw == prior and digest(raw) == src["body_sha256"], "prior source")
        data = read_va(node, start, size)
        require((start, start+size, digest(data)) ==
                (row["start"], row["end"], row["target_body_sha256"]), "registry")
        diff = [i for i in range(size) if raw[i] != data[i]]
        print(f"{row['id']} {name} raw={size-len(diff)}/{size} differences={diff}")
        print("object", raw.hex())
        print("target", data.hex())
        fields = {}
        for rel in obj.get_section_by_name(".rela.text." + name).iter_relocations():
            symbol = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"]).name
            pos, add = rel["r_offset"], rel["r_addend"]
            require(rel["r_info_type"] == 9 and add == -4 and raw[pos:pos+4] == bytes(4),
                    "object relocation")
            fields[pos] = pack("<i", slots[symbol] + add - (start + pos))
            print(f"+{pos:#x} GOTPCREL {symbol}{add} predicted={fields[pos].hex()}")
        compare(data, raw, fields)
        check_cfg(data, start, fields.keys())
        unwind(node, obj, name, start, size)
        for pos, reason in [(0, "instruction"), *((i, "GOT displacement") for i in fields)]:
            bad = bytearray(data)
            bad[pos] ^= 1
            try:
                compare(bad, raw, fields)
            except ValueError as exc:
                require(str(exc) == reason, "wrong rejection")
            else:
                raise ValueError("corruption accepted")
        print(f"verified={size}/{size} rejected instruction=1 GOT={len(fields)}")


def main():
    print(platform.python_version(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
    print(check_output(RUST + ["-V"], text=True).strip())
    with TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp) / "dispatch.o"
        args = RUST + ["--crate-type", "lib", "-O", "--target", "x86_64-unknown-linux-gnu",
                       "--emit=obj", "-o", str(path)]
        check_call(args + [str(HERE / "dispatch.rs")])
        with (ROOT / "artifacts/node/115/hl-node").open("rb") as image, path.open("rb") as f:
            require(digest(image.read()) == DIGEST, "node digest")
            print("node115", DIGEST)
            verify(ELFFile(image), ELFFile(f))
        word = Path(tmp) / "word.rs"
        word.write_text((HERE / "dispatch.rs").read_text().replace(
            "core::num::NonZeroUsize", "usize").replace("align.get()", "align"))
        check_call(args + [str(word)])
        with path.open("rb") as f:
            variant = ELFFile(f)
            sizes = [variant.get_section_by_name(".text." + n).data_size for n in STARTS]
            require(sizes == [46, 33, 54], "alignment control")
            print("usize control sizes", sizes)
        check_call(args + ["-Ctarget-cpu=x86-64-v3", str(HERE / "dispatch.rs")])
        with path.open("rb") as f:
            variant = ELFFile(f)
            sizes = [variant.get_section_by_name(".text." + n).data_size for n in STARTS]
            require(sizes == [36, 28, 44], "CPU control")
            print("x86-64-v3 control sizes", sizes)


if __name__ == "__main__":
    main()
