"""Trace the pretty writer through the actual linked escape instance."""
from pathlib import Path
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, digest, decode, references, pc, memcopy, VA

if not __debug__:
    raise RuntimeError("assertions required")


def replay_object(folder, role, linked, base, target, va, names):
    objects = []
    for path in sorted(folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o")):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for sec in obj.iter_sections():
                if sec.name.startswith(".rela.text.") and role in sec.name:
                    data = obj.get_section(sec["sh_info"]).data()
                    symbols = obj.get_section(sec["sh_link"])
                    rows = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                             symbols.get_symbol(r["r_info_sym"]).name)
                            for r in sec.iter_relocations()]
                    objects.append((data, rows))
    raw, rows = objects[0]
    assert all(o == objects[0] for o in objects)
    assert len(raw) == len(linked) == len(target)
    assert references(decode(raw)) == [r[0] for r in rows]
    print("objects", len(objects), digest(raw), "rows", rows)
    assert len(names) == len(rows)
    for body, addr in [(linked, base), (target, va)]:
        relocated = bytearray(raw)
        for (k, kind, add, name), expected in zip(rows, names):
            assert add == -4 and expected in name
            assert kind == (4 if raw[k-1] == 232 else 9)
            assert raw[k:k+4] == bytes(4)
            dst = pc(body, addr, k)
            relocated[k:k+4] = (dst+add-(addr+k)).to_bytes(4, "little", signed=True)
        assert relocated == body
    print("raw differences", [k for k in range(len(raw)) if linked[k] != target[k]],
          "relocated equal", len(raw))


def symbol(im, role):
    a, = [s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
          if role in s.name and s["st_size"]]
    return a


def escape(im, node=False):
    writer = VA if node else symbol(im, "TrailingStopOrderAction")
    calls = [(i.address, pc(im.body(writer), writer, i.address+1))
             for i in decode(im.body(writer)) if i.bytes[0] == 232]
    start = dict(calls)[546]
    assert [k for k, a in calls if a == start] == (
        [546, 1123, 1243, 1638] if node else [546, 1130, 1240, 1638])
    print("writer", hex(writer), im.frames[writer], digest(im.body(writer)),
          "sites", [hex(writer+k) for k, a in calls if a == start])
    body = im.body(start)
    assert len(body) == 552
    print("escape", hex(start), im.frames[start], digest(body), body.hex())
    fields = references(decode(body))
    assert len(fields) == 10
    slots = [pc(body, start, k) for k in fields]
    print("destinations", list(zip(fields, map(hex, slots))))
    table, digits, copy, _, reserve = slots[:5]
    assert slots == [table, digits, copy, digits, reserve, reserve, digits, reserve, copy, reserve]
    if node:
        assert (start, table, digits, copy, reserve) == (
            0x46708b0, 0x64e13d8, 0x64e13e0, 0x64df508, 0x43bd910)
    else:
        assert reserve == symbol(im, "7reserve21do_reserve_and_handle17h")
    memcopy(im, copy)
    print("memcpy GLOB_DAT", "reserve", im.frames[reserve], digest(im.body(reserve)))
    data = []
    for slot, name, n in [(table, "ser6ESCAPE", 256), (digits, "escape10HEX_DIGITS", 16)]:
        ptr = im.relative[slot]
        if not node:
            assert ptr == symbol(im, name)
        data.append(im.read(ptr, n))
        print(name, hex(ptr), data[-1].hex())
    return start, body, data, reserve


def check(data):
    table, digits = data
    expected = bytearray(b"u"*32 + bytes(224))
    for i, c in zip([8, 9, 10, 12, 13, 34, 92], b'btnfr"\\'):
        expected[i] = c
    assert table == expected and digits == b"0123456789abcdef"


if __name__ == "__main__":
    print("RE-005 #3912", SHA)
    node = Image(Path("artifacts/node/115/hl-node"), SHA)
    va, target, data, _ = escape(node, True)
    check(data)
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    builds = []
    for directory in sys.argv[1:]:
        folder = Path(directory)/"ordinary"
        im = Image(folder/"tagged_arm_rmp")
        base, body, tables, _ = escape(im)
        assert tables == data and im.unwind(base) == node.unwind(va)
        builds.append(body)
        replay_object(folder, "format_escaped_str_contents", body, base, target, va,
                      ["ESCAPE", "HEX_DIGITS", "memcpy", "HEX_DIGITS", "do_reserve", "do_reserve",
                       "HEX_DIGITS", "do_reserve", "memcpy", "do_reserve"])
    assert builds[0] == builds[1]
    for index, offset in [(0, 0), (0, 34), (0, 255), (1, 15)]:
        bad = list(map(bytearray, data))
        bad[index][offset] ^= 1
        try:
            check(bad)
        except AssertionError:
            print("rejected table edit", index, offset)
        else:
            raise AssertionError("accepted table edit")
    print("PASS")
