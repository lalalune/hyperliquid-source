"""Check the typed error path from spot removal to the four local drop bodies."""
import importlib.util
import io
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

root = Path("research/work-items")
sys.path.insert(0, str(root / "RE-004-node115-spot-signal-views"))
import join

spec = importlib.util.spec_from_file_location("sweep", root / "RE-004-node115-spot-sweep/census.py")
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
check, find, prior = sweep.check, sweep.find, sweep.prior
ref, sha, stores, views = sweep.ref, sweep.sha, sweep.stores, sweep.views

directory = Path(sys.argv[1])
outer, inner, io_error, nested = 0x2df6730, 0x2dfd080, 0x2df7230, 0x2dffc10
join.caller.CALLS[0] = ("4both17h", 4, stores.BOTH)
join.caller.CALLS[1] = ("twap_views..fail..Error$GT$", 4, outer)
report = join.join(directory)
removal, raw = stores.analyze(directory)
check(raw == (sweep.BASE / "bodies.bin").read_bytes(), "removal bytes")
calls = report["signal"]["calls"]
first, both = removal["records"]
check(calls[0]["symbol"] == ".text." + both["symbol"] and
      both["edges"][0]["symbol"] == first["symbol"], "removal chain")

objects = [ELFFile(io.BytesIO(p.read_bytes()))
           for p in directory.glob("view_probe*twap_views*rcgu.o.rcgu.o")]
owner, _, _ = find(objects, report["signal_symbol"])
image = ref.x.load_image(expected=views.DIGEST)
frames = {f["start"]: f for f in prior.eh_frame_records(image.blob, image.sections)[1]}
peer = (root / "RE-005-i3912-twap-json-drop/bodies.bin").read_bytes()
roles = {outer: "twap_views..fail..Error", io_error: "std..io..error..Error",
         inner: "twap_views..fail..Inner", nested: "twap_views..fail..tm..T"}
names = {}
for va, role in roles.items():
    obj, name, code = find(objects, "drop_in_place$LT$" + role + "$GT$")
    sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
    check(obj is owner and sym["st_info"]["bind"] == "STB_LOCAL", "drop scope")
    names[va] = name
    check(peer.startswith(code), "independent drop comparison")
    peer = peer[len(code):]
check(not peer and calls[1]["symbol"] == ".text." + names[outer]
      and calls[1]["site"] == 0x2d32baa, "miss edge")
print("Miss", calls[1])
tables = {0x615708: (outer, 0, 156), 0x615978: (outer, 624, 26),
          0x6159e0: (outer, 728, 7), 0x615d94: (inner, 0, 36)}


def dispatch(va, name, dest, start, count):
    section = ".rodata." + name
    data = owner.get_section_by_name(section)
    rels = owner.get_section_by_name(".rela" + section)
    size = 756 if va == outer else 144
    check(data.data() == bytes(size) and owner.get_section(rels["sh_info"]).name == section
          and rels.num_relocations() * 4 == size, "switch extent")
    symbols = owner.get_section(rels["sh_link"])
    target = ref.blob_at(image, dest, count * 4)
    placed = bytearray()
    for i in range(count):
        r = rels.get_relocation(start // 4 + i)
        sym = symbols.get_symbol(r["r_info_sym"])
        check(sym["st_info"]["type"] == "STT_SECTION" and
              owner.get_section(sym["st_shndx"]).name == ".text." + name and
              r["r_offset"] == start + i * 4 and r["r_info_type"] == 2, "switch field")
        placed.extend(struct.pack("<i", va + r["r_addend"] - (dest + i * 4)))
    def destinations(data):
        check(data == target, "switch destinations")

    destinations(placed)
    for i in range(count):
        bad = placed.copy()
        bad[4*i] ^= 1
        try:
            destinations(bad)
        except ValueError:
            continue
        raise AssertionError("accepted corrupted case")
    print("Rejected altered switch entries", count)
    if dest == 0x615708:
        for tag, address in [(61, 0x2df67f6), (212, 0x2df68cf), (216, 0x2df68bd)]:
            check(dest + struct.unpack_from("<i", placed, 4 * (tag-61))[0] == address,
                  "outer dispatch")
    print("Switch", hex(dest), count, target.hex())


def check_pads(va, table, native):
    # The four ff ff 01 tables encode offsets relative to the FDE start.
    check(table[:3] == b"\xff\xff\x01" and table[3] < 128, "call-site encoding")
    end = 4 + table[3]
    check(len(table) == (end+3) & ~3 and not any(table[end:]), "LSDA padding")
    entries = io.BytesIO(table[4:end])
    decoder = DWARFStructs(little_endian=True, dwarf_format=32, address_size=8).the_Dwarf_uleb128
    ins = {i.address: i for i in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(native, va)}
    pads = []
    while entries.tell() < table[3]:
        start, size, pad, action = (decoder.parse_stream(entries) for _ in range(4))
        check(not action and start+size <= len(native), "cleanup region")
        if pad:
            call, = [i for i in ins.values() if va+start <= i.address < va+start+size
                     and i.mnemonic == "call"]
            check(va+pad in ins and call.address + call.size == va+start+size and
                  (size == call.size or (size == 5 and call.op_str == "rax")), "landing pad")
            pads.append((hex(call.address), hex(va+pad)))
    expected = {
        outer: [("0x2df68eb", "0x2df68fd")],
        io_error: [("0x2df7271", "0x2df72ba")],
        inner: [("0x2dfd10e", "0x2dfd1cd"), ("0x2dfd18b", "0x2dfd1cf")],
        nested: [("0x2dffc8c", "0x2dffcbd")],
    }
    check(pads == expected[va], "landing pads")
    print("Landing pads", pads)


seen = set()
for va, name in names.items():
    obj, _, code = find(objects, name)
    native = ref.blob_at(image, va, len(code))
    row = stores.helper(objects, name, image, va)
    check(row["relocation_qualified"], "code")
    bindings = []
    for field, (offset, symbol, address) in zip(row["fields"], row["edges"], strict=True):
        dest = int(address, 16)
        if dest in tables:
            parent, start, count = tables[dest]
            check(parent == va and dest not in seen and symbol == ".rodata." + name and
                  field["kind"] == 2 and field["addend"] == start - 4, "table reference")
            dispatch(va, name, dest, start, count)
            seen.add(dest)
            dest -= start  # PC32 addend already includes the subtable offset.
        else:
            check(field["addend"] == -4, "addend")
            if dest == 0x64df4a0:
                check(field["kind"] == 9 and symbol == "_rjem_sdallocx" and
                      image.relative()[dest] == 0x635de30, "release")
            else:
                expected = "_Unwind_Resume" if dest == 0x63f0a50 else ".text." + names[dest]
                check(field["kind"] == 4 and symbol == expected, "direct edge")
        bindings.append(dict(binding=hex(dest)))
    views.place(va, code, native, row["fields"], bindings)
    print(hex(va), name, len(code), row["raw_equal_bytes"], sha(code), sha(native))
    print("Fields", row["fields"], row["edges"])
    print("Object", code.hex())
    print("Target", native.hex())
    print("Controls", views.controls(va, code, native, row["fields"], bindings))
    print(frames[va])
    info = sweep.unwind(image, obj, frames[va], name)
    check(info["cfi_equal"], "drop CFI")
    check_pads(va, bytes.fromhex(info["source_lsda"]), native)
    print("CIE", info["source_cie"], info["target_cie"])
check(seen == tables.keys(), "missing switch")
