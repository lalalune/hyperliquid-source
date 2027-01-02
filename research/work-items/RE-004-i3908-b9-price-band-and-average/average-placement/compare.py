"""Bind a single ThinLTO function's RELA records to independent witnesses."""
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "research/work-items/RE-001-node115-registry-row-labels")
import verify as elf

pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
if not __debug__ or elf.sha(raw) != pin:
    raise ValueError("target or assertion mode")
im = elf.Image(raw)
dyn = im.relocs()
bounds = {(r["start"], r["end"]) for r in elf.eh_frame_records(raw, im.sections)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-004 #3908", pin, "capstone", cs.__version__, sys.version.split()[0])


def witness(site, mnemonic):
    start, end = next((a, b) for a, b in bounds if a <= site < b)
    rows = list(md.disasm(im.get(start, end-start), start))
    assert rows[-1].address + rows[-1].size == end
    i, = [r for r in rows if r.address == site]
    assert i.mnemonic == mnemonic
    if i.imm_size == 4 and mnemonic == "call":
        addr = i.operands[0].imm
    else:
        assert any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                   for o in i.operands)
        addr = i.address + i.size + i.disp
    print("witness", hex(start), hex(end), hex(site), i.bytes.hex(), mnemonic, hex(addr))
    return addr


def callee(addr, got=False):
    dest = addr
    if got:
        kind, dest, _ = dyn[addr]
        assert kind == 8
    end, = [y for x, y in bounds if x == dest]
    print("callee", hex(addr), hex(dest), hex(end), elf.sha(im.get(dest, end-dest)))
    return addr


def metadata(site):
    addr = witness(site, "lea")
    kind, path, _ = dyn[addr]
    assert kind == 8 and im.get(path, 19) == b"l1/src/perp_meta.rs"
    line = im.get(addr+8, 16)
    print("perp_meta", hex(path), hex(addr), line.hex())
    return line, addr


def extract(objpath, symbol, once_path):
    data = objpath.read_bytes()
    sects = elf.sections(data)

    def blob(s):
        return data[s["offset"]:s["offset"]+s["size"]]

    def get(n):
        s, = [s for s in sects if s["name"] == n]
        return blob(s)

    strings = get(".strtab")
    syms = list(struct.iter_unpack("<IBBHQQ", get(".symtab")))

    def label(s):
        return strings[s[0]:].split(b"\0")[0].decode()

    f, = [s for s in syms if label(s) == symbol and s[3]]
    name = sects[f[3]]["name"]
    body = get(name)
    assert f[1] & 15 == 2 and f[4:] == (0, len(body))
    refs = []
    for off, info, add in struct.iter_unpack("<QQq", get(".rela"+name)):
        s = syms[info >> 32]
        sec = sects[s[3]]
        if sec["name"].startswith(".data.rel.ro.") and sec["size"] == 24:
            slot, link, bias = struct.unpack("<QQq", get(".rela"+sec["name"]))
            assert slot == 0 and link & 0xffffffff == 1
            string = syms[link >> 32]
            pos = string[4]+bias
            length, = struct.unpack_from("<Q", blob(sec), 8)
            text = blob(sects[string[3]])[pos:pos+length]
            if length == 19:
                assert text == b"l1/src/perp_meta.rs"
            else:
                assert text == once_path
            print("path", text.decode())
        refs.append((off, info & 0xffffffff, add, label(s), sec["name"], blob(sec)[s[4]:s[4]+(s[5] or 56)]))
    return body, refs


def compare(folder, batch, start, stop, resolve, once_path=None):
    doc = json.loads((folder/"windows.json").read_bytes())
    idx, = [j for j, r in enumerate(doc["windows"]) if r["start"] == start]
    row = doc["windows"][idx]
    pos = row["source"]["offset"]
    assert (start, stop) in bounds and (row["start"], row["end"]) == (start, stop)
    sym = next(x["compiled_symbol"] for group in doc.values() if isinstance(group, list)
               for x in group if isinstance(x, dict) and x.get("start_hex") == hex(start))
    prefix = sym.rsplit("17h", 1)[0] + "17h"
    results = []
    for run in (1, 2):
        deps = Path(f"work/i3908/avg{run}/x86_64-unknown-linux-gnu/release/deps")
        obj, = [p for p in sorted(deps.glob(f"hl_i3908_{batch}_bin-*.o"))
                if b".rela.text."+prefix.encode() in p.read_bytes()]
        sym = prefix + obj.read_bytes().split(b".rela.text."+prefix.encode(), 1)[1].split(b"\0")[0].decode()
        print("build", run, elf.sha(obj.read_bytes()), sym)
        results.append(extract(obj, sym, once_path))
    assert results[0] == results[1]
    body, refs = results[0]
    assert len(body) == stop-start and elf.sha(body) == row["source"]["body_sha256"]
    assert body == (folder/"bodies.bin").read_bytes()[pos:pos+len(body)]
    print("compiler", elf.sha(body), body.hex())
    linked = bytearray(body)
    fields = {}
    for i in md.disasm(body, start):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
        if i.mnemonic == "call" and i.imm_size == 4:
            fields[i.address-start+i.imm_offset] = 4
        elif any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
                 for o in i.operands):
            assert i.disp_offset+4 == i.size and not i.imm_size
            fields[i.address-start+i.disp_offset] = 9 if i.mnemonic == "call" else 2
    assert i.address+i.size == stop
    assert [(o, k, a, 4) for o, k, a, *_ in refs] == [
        (r["offset"], r["kind"], r["addend"], r["width"]) for r in doc["relocations"][idx]]
    for off, kind, add, label, sec, data in refs:
        assert fields.pop(off) == kind and body[off:off+4] == bytes(4)
        assert add == -4
        dest = resolve(kind, label, sec, data)
        struct.pack_into("<i", linked, off, dest+add-start-off)
        print("RELA", off, kind, add, label or sec, data.hex(), hex(dest), linked[off:off+4].hex())
    assert not fields
    target = im.get(start, stop-start)
    print("placed", elf.sha(linked), linked.hex())
    print("FDE", hex(start), hex(stop), elf.sha(target), target.hex())
    assert linked == target
    for j in range(len(body)):
        bad = linked.copy()
        bad[j] ^= 1
        assert bad != target
    for off, *_ in refs:
        bad = linked.copy()
        struct.pack_into("<i", bad, off, struct.unpack_from("<i", linked, off)[0]+8)
        assert bad != target
    print(json.dumps(dict(before=sum(x == y for x, y in zip(body, target)),
                          placed_equal=len(body), masks=0, byte_controls=len(body),
                          wrong_destinations=len(refs))))
