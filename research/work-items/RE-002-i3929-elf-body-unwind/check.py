"""Place Hyper body cleanup switch tables and compare unwind data with the fork."""
from hashlib import sha256
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "tools")
import unwind_compare_115 as u


def digest(data):
    return sha256(data).hexdigest()


def probe(directory):
    path, = [p for p in sorted((Path(directory)/"release/deps").glob("hl_hf_probe-*.hl_hf_probe.*cgu.05.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    data = path.read_bytes()
    obj = u.Object(data)
    (names, sec, offset, length), = (row for row in obj.functions()
        if any("44drop_in_place$LT$hyper..body..body..Body$GT$" in n for n in row[0]))
    assert offset == 0 and length == 694 and len(obj.section(sec)) == length
    code, fields = obj.body(sec, offset, length)
    assert len(fields) == 23 and all(w == 4 for _, w in fields)
    print(path.name, digest(data), names[0], digest(code))
    print("fields", *(at for at, _ in fields))
    return obj, sec, code, fields


def chunks(raw, at):
    size = struct.unpack_from("<I", raw, at)[0] + 4
    return raw[at:at+size]


def main(harness, build, alternate):
    assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    t = u.load_target()
    print("node #115", u.SHA256)
    print("Cargo.lock", digest((Path(harness)/"Cargo.lock").read_bytes()))
    obj, sec, code, fields = probe(build)
    other, other_sec, old, old_fields = probe(alternate)
    assert old_fields == fields
    assert [i for i in range(len(code)) if code[i] != old[i]] == list(range(244, 250))
    print("atomic at +244", code[244:250].hex(), old[244:250].hex())
    frame = obj.frame(sec, 0)
    assert not u.differences(frame, other.frame(other_sec, 0))
    assert frame["personality"] == "rust_eh_personality" and frame["types"] == ()
    assert frame["filters"] == {1: (-1,)} and len(frame["sites"]) == 19
    # Object FDE and associated table, including any section alignment bytes.
    eh, pos, end, _, cie = obj._sites[sec, 0]
    raw = obj.section(eh)
    rel = obj.relocations(eh)
    assert obj.place(rel[pos+8]) == (sec, 0)
    ls, start = obj.place(rel[pos+17])
    assert start == 0 and not obj.relocations(ls)
    lsda = obj.section(ls)
    assert lsda.startswith(frame["lsda"]) and not any(lsda[len(frame["lsda"]):])
    print("object CIE", hex(cie), chunks(raw, cie).hex())
    print("object FDE", hex(pos), raw[pos:end].hex())
    print("object LSDA", len(frame["lsda"]), len(lsda), lsda.hex())
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    ins = list(md.disasm_lite(code, 0))
    boundaries = {a for a, _, _, _ in ins} | {len(code)}
    assert ins[-1][0] + ins[-1][1] == len(code)
    for a, size, pad, action in frame["sites"]:
        assert {a, a+size, pad} <= boundaries and pad < len(code)
        calls = [ip for ip, n, m, _ in ins if m == "call" and a <= ip < a+size]
        assert not pad or calls
        print("site", a, size, pad, action, "calls", *calls)

    # Derive label offsets from compiler PC32 addends, with the table as base.
    tab, delta = obj.place(obj.relocations(sec)[17])
    assert delta == -4 and obj.section(tab) == bytes(16)
    labels = []
    for off, (kind, index, addend) in sorted(obj.relocations(tab).items()):
        section, value = obj.place((kind, index, addend))
        assert section == sec and kind == 2 and off == len(labels)*4
        labels.append(value-off)
    assert len(labels) == 4 and set(labels) < boundaries
    print("labels", *labels)
    # Search without the node LEA. Each aligned first word implies a function VA.
    candidates = {a for a, f in t.fdes.items() if f["end"]-a == len(code)
                  and u.same_code(code, fields, t.body(a, len(code)))}
    ro = t.secs[".rodata"]
    data = t.data[ro["offset"]:ro["offset"]+ro["size"]]
    tables = {}
    for offset in range(-ro["address"] % 4, len(data)-15, 4):
        va = ro["address"]+offset
        a = va + struct.unpack_from("<i", data, offset)[0] - labels[0]
        if a in candidates:
            want = struct.pack("<4i", *(a+label-va for label in labels))
            if data[offset:offset+16] == want:
                assert a not in tables
                tables[a] = (va, want)
    assert len(candidates) == 20 and set(tables) == candidates

    # Independently check the runtime binary search index and dynamic import.
    hdr = t.secs[".eh_frame_hdr"]
    base = hdr["address"]
    h = t.data[hdr["offset"]:hdr["offset"]+hdr["size"]]
    assert h[:4] == bytes.fromhex("011b033b")
    index = {base+x:base+y for x,y in struct.iter_unpack("<ii", h[12:])}
    assert len(index) == struct.unpack_from("<I", h, 8)[0]
    dyn = t.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", t.data[dyn["offset"]:dyn["offset"]+dyn["size"]])
    imports = list(t._symtab(".dynsym", ".dynstr"))
    memcpy, = [(at, imports[info >> 32][0]) for at,info,add in entries
               if at == 0x64df508 and info & 0xffffffff == 6 and not add]
    assert memcpy[1] == "memcpy"
    print("GLOB_DAT", hex(memcpy[0]), memcpy[1])
    seen, cies, total = set(), set(), 0
    for a in sorted(candidates):
        va, want = tables[a]
        body = t.body(a, len(code))
        assert a+21+struct.unpack_from("<i", body, 17)[0] == va
        assert not any(va+i in t.slots for i in range(16))
        assert not u.same_code(old, old_fields, body)
        assert not u.same_code(code, fields, body[1:])
        linked = t.frame(a)
        assert not u.differences(frame, linked)
        assert linked["sites"] == frame["sites"] and linked["filters"] == frame["filters"]
        fde, table, cie = (linked[k] for k in ("fde", "lsda_va", "cie_va"))
        assert index[a] == fde
        full = t._record_bytes(fde)
        where = t._offset(".gcc_except_table", table)
        assert t.data[where:where+len(lsda)] == lsda
        assert table not in seen
        seen.add(table)
        if cie not in cies:
            cies.add(cie)
            slot = t.cies[cie]["personality_slot"]
            print("CIE", hex(cie), t._record_bytes(cie).hex(), hex(slot), t.slots[slot])
        # Only three FDE fields change at link time. Re-encode them from
        # independently parsed locations and require exact equality everywhere.
        expected = bytearray(raw[pos:end])
        struct.pack_into("<Ii", expected, 4, fde+4-cie, a-(fde+8))
        struct.pack_into("<i", expected, 17, table-(fde+17))
        assert expected == full
        assert all(expected != full[:i]+bytes([b^1])+full[i+1:] for i,b in enumerate(full))
        damaged = bytearray(linked["lsda"])
        damaged[5] ^= 1
        assert u.differences(frame, dict(linked, lsda=bytes(damaged))) == ["lsda"]
        assert u.differences(frame, dict(linked, personality=None)) == ["personality"]
        assert va+struct.unpack_from("<i", want, 0)[0]+1-a not in boundaries
        equal = sum(x == y for x,y in zip(body, code))
        total += equal
        print("match", hex(a), digest(body), equal, hex(va), want.hex(), hex(table),
              hex(cie), hex(fde), full.hex())
    assert all(y-x >= len(lsda) for x,y in zip(sorted(seen), sorted(seen)[1:]))
    print("count", len(seen), "raw text", total, "of", len(code)*len(seen),
          "LSDA", len(lsda)*len(seen), "FDE", (end-pos)*len(seen),
          "switch", 16*len(seen), "distinct CIE", len(cies))
    from callers import compare
    compare(t, obj, sec, candidates)
    print("controls passed: short body, alternate atomic, FDE bit per byte, LSDA mutation, missing personality, interior arm")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    main(*sys.argv[1:])
