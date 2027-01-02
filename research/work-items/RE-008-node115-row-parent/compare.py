"""Static #115 comparison of two optional state drops and their cleanup graphs."""
import hashlib
import io
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LENGTH = dict(Pending=212, Rows=143, State=161, Wv=79, Stream=228, Buffer=103)
COPIES = (
    dict(Pending=0x2a93cb0, Rows=0x2abefc0, State=0x2ab4880, Wv=0x2ab9910,
         Stream=0x2abbcc0, Buffer=0x2a96830, owner=0x2aaf230, root=0x2aeaef0,
         call=0x2aef97b, loc=0x2aeb5f3, slot=0x6447ef0),
    dict(Pending=0x2c82830, Rows=0x2ca2eb0, State=0x2c9a120, Wv=0x2c9d5b0,
         Stream=0x2c9f2c0, Buffer=0x2c84a50, owner=0x2c95690, root=0x2cb6500,
         call=0x2cbaf55, loc=0x2cb6c13, slot=0x644e290),
)
FREE = "_rjem_sdallocx"
RESUME = "_Unwind_Resume"
DROP = "up..Wv$u20$as"
PANIC = "panic_in_cleanup"
BUF_DROP = "BufWriter$LT$W$GT$$u20$as"
DIRECT = {"Liner6writer": 0x14c3950, "flush_buf": 0x1533e80,
          "std..io..error..Error": 0x14c4d00, BUF_DROP: 0x2337a10}
SLOTS = {"close": 0x64dfe78, FREE: 0x64df4a0, DROP: 0x64e10a0, PANIC: 0x64df4c0}
BINDINGS = {0x64df4a0: 0x635de30, 0x64e10a0: 0x1570bf0, 0x64df4c0: 0x1680cab}
FIELDS = {
    "Stream": {20: "Liner6writer", 28: "flush_buf", 48: "std..io..error..Error", 76: BUF_DROP,
               96: FREE, 105: "close", 134: FREE, 167: FREE, 176: "close", 190: "Buffer",
               210: FREE, 218: RESUME, 224: PANIC},
    "Buffer": {23: BUF_DROP, 43: FREE, 59: "close", 82: FREE, 91: "close", 99: RESUME},
    "Pending": {23: "State", 69: FREE, 170: FREE, 200: "Rows", 208: RESUME},
    "Rows": {40: FREE, 129: FREE},
    "State": {13: "Stream", 33: FREE, 46: DROP, 71: FREE, 100: FREE, 108: RESUME,
              131: FREE, 143: "Wv", 151: RESUME, 157: PANIC},
    "Wv": {9: DROP, 36: FREE, 67: FREE, 75: RESUME},
}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def sha(code):
    return hashlib.sha256(code).hexdigest()


def relocations(obj, section):
    rel = obj.get_section_by_name(".rela" + section)
    table = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        s = table.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


def extract(folder, stream=False):
    crate = "driver" if stream else "rowtest"
    names = ({"Stream": "Option$LT$driver..liner..Liner$", "Buffer": "Option$LT$std..io..buffered..bufwriter..BufWriter$"}
             if stream else {role: ".."+role+"$" for role in ("State", "Rows", "Pending", "Wv")})
    result = {}
    for path in sorted(folder.glob(f"{crate}.{crate}.*.o")):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if "drop_in_place" not in sym.name or not sym["st_size"]:
                continue
            for role, stem in names.items():
                if stem not in sym.name:
                    continue
                sec = obj.get_section(sym["st_shndx"])
                check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0
                      and sym["st_size"] == sec["sh_size"] and sec.name == ".text."+sym.name,
                      "symbol bounds")
                links = {i: name for i, kind, add, name in relocations(obj, ".eh_frame")
                         if kind == 2 and add == 0}
                pc, = [k for k, v in links.items() if v == sec.name]
                frames = obj.get_section_by_name(".eh_frame").data()
                n = struct.unpack_from("<I", frames, pc-8)[0]+4
                frame = frames[pc-8:pc-8+n]
                check(struct.unpack_from("<I", frame, 12)[0] == sym["st_size"], "FDE range")
                lsda = b""
                if frame[16]:
                    check(frame[16] == 4 and links[pc+9] == ".gcc_except_table."+sym.name,
                          "LSDA association")
                    lsda = obj.get_section_by_name(links[pc+9]).data()
                check(role not in result, "duplicate role")
                result[role] = (sym.name, sec.data(), list(relocations(obj, sec.name)), frame, lsda)
    check(result.keys() == names.keys(), "missing roles")
    return result


def predict(build, role, addresses):
    va = addresses[role]
    _, body, rows, _, _ = build[role]
    result = bytearray(body)
    check(len(body) == LENGTH[role] and [r[0] for r in rows] == list(FIELDS[role]), "fields")
    for off, kind, add, symbol in rows:
        key = FIELDS[role][off]
        if key == "Stream":
            check("..Nested$" in symbol, "stream stand-in")
        elif key in build:
            check(symbol == ".text."+build[key][0], "different helper")
        else:
            check(key in symbol, "wrong symbol")
        check(kind == (9 if key in SLOTS else 4) and add == -4 and body[off:off+4] == bytes(4),
              "wrong RELA")
        struct.pack_into("<i", result, off, addresses[key] - (va+off+4))
    return bytes(result)


def run(tmp):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target hash")
    print("RE-008 #115", SHA)
    elf = ELFFile(io.BytesIO(data))
    def read(a, n):
        p, = elf.address_offsets(a, n)
        return data[p:p+n]

    fdes = {r["start"]: r for r in eh_frame_records(data)[1]}
    relative = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
                if t == 8}
    for slot, value in BINDINGS.items():
        check(relative[slot] == value, "GOT")
        print("RELATIVE", hex(slot), hex(value))
    plt = 0x63f0a50
    target = plt+6+struct.unpack("<i", read(plt+2, 4))[0]
    rel = elf.get_section_by_name(".rela.plt")
    r, = [r for r in rel.iter_relocations() if r["r_offset"] == target]
    check(read(plt, 2) == bytes.fromhex("ff25") and r["r_info_type"] == 7 and
          elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name == RESUME, "PLT")

    dyn = elf.get_section_by_name(".rela.dyn")
    close, = [r for r in dyn.iter_relocations() if r["r_offset"] == SLOTS["close"]]
    check(close["r_info_type"] == 6 and close["r_addend"] == 0 and
          elf.get_section(dyn["sh_link"]).get_symbol(close["r_info_sym"]).name == "close", "close GOT")
    print("GLOB_DAT", hex(SLOTS["close"]), "close")
    def combined(folder):
        return extract(folder) | extract(folder, True)

    wide = extract(tmp/"wide", True)["Stream"][1]
    check(len(wide) == 139, "import limit control")
    print("wide", len(wide), sha(wide))
    build = combined(tmp/"first")
    check(build == combined(tmp/"second"), "build instability")
    for kind, length in (("binary", 228), ("single", 201)):
        control = extract(tmp/kind)["Pending"][1]
        check(len(control) == length, kind)
        print(kind, len(control), sha(control))
    for role, (name, body, rows, frame, lsda) in sorted(build.items()):
        print(role, name, len(body), sha(body), rows)
        print("frame", frame.hex(), "LSDA", lsda.hex() or "absent")

    for copy in COPIES:
        addr = {**copy, **DIRECT, **SLOTS, RESUME: plt}
        loc, root, owner = (addr[k] for k in ("loc", "root", "owner"))
        lea = read(loc, 7)
        check(root <= loc < fdes[root]["end"]-6 and lea[:3] == bytes.fromhex("488d35")
              and loc+7+struct.unpack("<i", lea[3:])[0] == addr["slot"]
              and relative[addr["slot"]] == 0x436a23 and read(0x436a23, 19) == b"node/src/hl_node.rs"
              and struct.unpack("<QII", read(addr["slot"]+8, 16)) == (19, 444, 17), "Location")
        print(hex(root), hex(fdes[root]["end"]), hex(loc), lea.hex(), "hl_node.rs:444:17")
        check(fdes[owner]["end"] == owner+998 and fdes[addr["Stream"]]["end"] == addr["Stream"]+228,
              "neighbor FDE")
        for start, pc, dest in ((root, addr["call"], owner), (owner, owner+192, addr["Pending"]),
                                (owner, owner+784, addr["Pending"])):
            call = read(pc, 5)
            check(start <= pc <= fdes[start]["end"]-5 and call[0] == 232 and
                  pc+5+struct.unpack("<i", call[1:])[0] == dest, "owner edge")
            print(hex(pc), call.hex(), "->", hex(dest))
        for role in LENGTH:
            va = addr[role]
            f = fdes[va]
            _, body, rows, frame, lsda = build[role]
            code = read(va, f["end"]-va)
            placed = predict(build, role, addr)
            check(code == placed, (role, "placed mismatch"))
            real = read(f["fde"], len(frame))
            check(real[:4] == frame[:4] and real[12:17] == frame[12:17]
                  and real[17+frame[16]:] == frame[17+frame[16]:], "FDE")
            check((f["lsda"] is None and not lsda) or
                  (lsda and f["lsda"] and read(f["lsda"], len(lsda)) == lsda), "LSDA")
            if role == "Wv":
                origin = 0x1696730
                check(fdes[origin]["end"] == origin+79 and
                      predict(build, role, dict(addr, Wv=origin)) == read(origin, 79), "storage twin")
            for i in range(len(code)):
                check(placed != code[:i]+bytes([code[i]^1])+code[i+1:], "accepted mutation")
            check(placed != code[:-1] and placed != code+b"\0", "boundary controls")
            raw = sum(x == y for x, y in zip(body, code, strict=True))
            print(role, hex(va), hex(f["end"]), sha(code), "raw", raw, "outside", len(code)-4*len(rows),
                  "placed", len(placed), "FDE", hex(f["fde"]), "LSDA", hex(f["lsda"] or 0))
        other = COPIES[1] if copy == COPIES[0] else COPIES[0]
        for key in ("State", "Rows"):
            check(predict(build, "Pending", dict(addr, **{key: other[key]})) !=
                  read(addr["Pending"], 212), "wrong twin")
    print("two builds agree, 12/12 placed, 1852 mutations, 24 boundaries, 4 wrong twin bindings rejected")


if __name__ == "__main__":
    run(Path(sys.argv[1]))
