"""Check the actual selected ELF frames against the local Hyper staticlib objects."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import tarfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SRC = HERE.parents[2] / "src"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# first address -> (FDE virtual address, length, compiler symbol substring)
SELECTED = {
    0x2e7c100: (0x11b6900, 5385, "13ConnectingTcp3new17h"),
    0x2e7d610: (0xd9c490, 964, "13get_host_port17h"),
    0x2e7d9e0: (0x11b6954, 367, "19ConnectingTcpRemote3new17h"),
    0x2e7db50: (0x11b6988, 3229, "4http7connect17h"),
    0x17457f0: (0x107e6ac, 10479, "HttpConnector$LT$R$GT$$u20$as$u20$tower_service"),
    0x159d600: (0x105500c, 5303, "HttpConnector$LT$R$GT$$u20$as$u20$tower_service"),
    0x2a64e20: (0x116e578, 5380, "HttpConnector$LT$R$GT$$u20$as$u20$tower_service"),
    0x15aeae0: (0x1057060, 3820, "core..future..future..Future$GT$4poll17h"),
    0x16f6f90: (0x107747c, 3878, "core..future..future..Future$GT$4poll17h"),
    0x2b11c60: (0x117d5c8, 3820, "core..future..future..Future$GT$4poll17h"),
}


def digest(data):
    return sha256(data).hexdigest()


def verify_vendor():
    import os
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    result = {}
    for archive, folder, expected, differences in (
        ("hyper-0.14.16", "hyper-fork", "b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55", ["src/client/connect/http.rs"]),
        ("hyper-tls-0.5.0", "hyper-tls-fork", "d6183ddfa99b85da61a140bea0efc93fdf56ceaa041b37d553518030827f9905", []),
    ):
        source = next(p for p in cache.glob("*/" + archive + ".crate") if digest(p.read_bytes()) == expected)
        with tarfile.open(source) as tar:
            vcs = json.load(tar.extractfile(archive + "/.cargo_vcs_info.json"))
            inputs = {s.name.split("/", 1)[1]: tar.extractfile(s).read() for s in tar if s.isfile()
                      and s.name.startswith((archive + "/src/", archive + "/LICENSE"))}
        changed = sorted(k for k, data in inputs.items() if data != (SRC / folder / k).read_bytes())
        assert changed == differences
        result[folder] = dict(archive_sha256=expected, vcs=vcs, src_and_license_files=len(inputs),
                              modified_files_within_src_and_license=changed)
    return result


def records(elf, section):
    table = elf.get_section_by_name(".symtab")
    for rel in elf.get_section_by_name(".rela" + section.name).iter_relocations():
        sym = table.get_symbol(rel["r_info_sym"])
        yield rel, sym


def referent(elf, section, offset):
    edge, = [(r, s) for r, s in records(elf, section) if r["r_offset"] == offset]
    r, sym = edge
    assert r["r_info_type"] == 1 and sym["st_value"] == r["r_addend"] == 0
    return elf.get_section(sym["st_shndx"])


def host_port(elf, section, body, target):
    fields, mask = [], set()
    trace_refs = []
    for r, sym in records(elf, section):
        o, kind = r["r_offset"], r["r_info_type"]
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        assert kind in (2, 4, 9) and body[o:o + 4] == bytes(4)
        disp = struct.unpack_from("<i", target, o)[0]
        addr = 0x2e7d610 + o + disp - r["r_addend"]
        fields.append([o, kind, r["r_addend"], label, hex(addr)])
        mask.update(range(o, o + 4))
        if "__CALLSITE" in label:
            assert addr == 0x64f2ce0
            trace_refs.append(o)
            meta = referent(elf, elf.get_section(sym["st_shndx"]), 0)
            assert struct.unpack_from("<I", meta.data(), 12)[0] == 287
        if o == 901:
            assert addr == 0x645a1f8
            loc = elf.get_section(sym["st_shndx"])
            assert struct.unpack_from("<II", loc.data(), 16) == (287, 5)
    assert trace_refs == [218, 240, 272, 588, 833] and any(row[0] == 901 for row in fields)
    assert len(mask) == 148 and len(fields) == 37 and len(target) == len(body) == 964

    def equal(data, ignore):
        return len(data) == len(body) and all(i in ignore or data[i] == b for i, b in enumerate(body))

    assert equal(target, mask)
    assert not equal(target[:-1], mask)
    assert not equal(target[1:] + b"\0", mask)
    assert not equal(target[:45] + bytes([target[45] ^ 32]) + target[46:], mask)
    assert not equal(target, mask - set(range(fields[0][0], fields[0][0] + 4)))
    assert body[43:47] == bytes.fromhex("807e7000")
    return dict(raw_equal=sum(a == b for a, b in zip(body, target)), fixed_equal=len(body)-len(mask),
                relocation_offset_kind_addend_symbol_target=fields, trace_offsets=trace_refs,
                object_line=287, object_column=5, controls_rejected=["truncate", "shift", "field_offset", "omit_first_relocation"])


def measure(folder, data):
    rows = {}
    for p in sorted(Path(folder).glob("hyper_connector_probe-*.hyper*.rcgu.o")):
        with p.open("rb") as fp:
            if fp.read(4) != b"\x7fELF":
                continue
            fp.seek(0)
            elf = ELFFile(fp)
            assert elf["e_machine"] == "EM_X86_64"
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                    continue
                for va, (fde, size, pattern) in SELECTED.items():
                    if pattern not in sym.name or ("$GT$" in pattern and sym["st_size"] < 2000):
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    assert sym["st_value"] == 0 and len(sec.data()) == sym["st_size"] and sec["sh_flags"] & 4
                    raw = sec.data()
                    start, extent = struct.unpack_from("<iI", data, fde + 8)
                    assert (fde + 8 + start, extent) == (va, size)
                    target = data[va - 0x1000:va - 0x1000 + size]
                    row = dict(fde=hex(fde), target_size=size, target_sha256=digest(target),
                               source_size=len(raw), source_sha256=digest(raw), symbol=sym.name)
                    if va == 0x2e7d610:
                        row.update(host_port(elf, sec, raw, target))
                    else:
                        assert size != len(raw)
                        row["status"] = "extent-mismatch"
                    assert hex(va) not in rows
                    rows[hex(va)] = row
    assert set(rows) == {hex(a) for a in SELECTED}, rows.keys()
    return rows


def anchors(data):
    # This exact ELF has .text VA - file offset = 0x1000 and .data.rel.ro = 0x2000.
    links = {o: a for o, k, a in struct.iter_unpack("<QQq", data[0x6be8:0x6be8 + 0x163cc8]) if k == 8}
    paths = {}
    for va, pair in ((0x645a110, (494, 21)), (0x645a1f8, (287, 5)), (0x645a230, (546, 55))):
        n, line, col = struct.unpack_from("<QII", data, va-0x2000+8)
        path = data[links[va]:links[va]+n].decode()
        assert path == "z_forks/hyper-fork/src/client/connect/http.rs" and (line, col) == pair
        paths[hex(va)] = [path, line, col]
    assert links[0x64f2ce0] == 0x645a180 and links[0x645a180 + 64] == 0x64f2ce0
    assert struct.unpack_from("<I", data, 0x645a180-0x2000+12)[0] == 287
    assert data[links[0x645a190]:links[0x645a190]+55] == b"event z_forks/hyper-fork/src/client/connect/http.rs:287"
    assert data[0x44be0e:0x44be0e+27] == b"\x12two matching urls \xc0\x01 \xc0\x01 \xc0\0"
    assert data[0x44e4d0:0x44e4d0+34] == b"\x17hyper-fork only trying \xc0\x04 on \xc0\x01\n\0"
    assert data[0x6247ac:0x6247ac+36] == b"https required but URI was not https"
    assert links[0x6440d68+24] == 0x294f520 and links[0x6440e00+24] == 0x2a35030
    assert links[0x6446298+24] == 0x2a64e20 and links[0x6440da8+32] == 0x2e9a640
    return paths


if __name__ == "__main__":
    import mmap
    assert __debug__ and len(sys.argv) == 3
    with open("artifacts/node/115/hl-node", "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        assert digest(image) == TARGET
        files = verify_vendor()
        loc = anchors(image)
        first, second = (measure(folder, image) for folder in sys.argv[1:])
        assert first == second
        print(json.dumps(dict(target_sha256=TARGET, source=files, locations=loc,
                              repeat_identical=True, measurements=first), sort_keys=True, indent=2))
