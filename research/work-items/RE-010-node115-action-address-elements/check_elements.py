"""Node #115 tuple address serialization, synthetic inputs and clean Rust comparisons."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.with_name("RE-010-node115-action-inner-writer")
sys.path.insert(0, str(PREVIOUS))
import verify_writer as writer
from entries import ACT, OUT, RDI, RSI, RDX, RAX, INNER, SHA, model, require, signing
from compare_entries import definitions, relocations, select, edge
from linked import bind, read, reject, sha, symbol, portable, Object
import byte_progress

BUILD = writer.BUILD.parent / "address-proof"
ADDRESSES = (writer.USER, writer.SIGNER)
UINT, HEX, STRING, FREE = 0x3d517e0, 0x2eabb50, 0x41c6110, 0x635de30
EDGES = {
    0x48: (4, writer.LENGTH, "write_array_len"),
    0x8d: (4, UINT, "write_uint"),
    0xb9: (9, 0x64df4a0, "_rjem_sdallocx"),
    0xfa: (9, 0x64e4d08, "to_hex_raw"),
    0x105: (4, STRING, "write_str"),
}
HIGH = 1 << 63


def probe(image):
    oracle = signing.Oracle(image)
    address, serializer, vec = ACT+64, ACT+128, ACT+160
    dst, pending = model.HEAP_BASE+0x200000, model.HEAP_BASE+0x210000

    def case(entry, data, buffered, fail):
        def run(cpu, mem):
            cpu.seen.clear()
            released = []
            cpu.slots[FREE] = lambda m: released.append([m.regs[k] for k in (RDI, RSI, RDX)])
            if fail:
                # write_str returns a pair in registers, the two integer
                # writers use an indirect result. Tag 2 denotes success.
                def inject(machine):
                    if fail == STRING:
                        machine.regs[RAX], machine.regs[RDX] = 1, 0xabc
                        machine.keep_rdx = True
                    else:
                        dest = machine.regs[RDI]
                        mem.put_bytes(dest, struct.pack("<QQ", 1, 0xabc))
                        machine.regs[RAX] = dest

                cpu.real = cpu.real - {fail}
                cpu.calls[fail] = inject
            state = (2, pending, 2) if buffered else (HIGH, 1, 0)
            mem.put_bytes(ACT, struct.pack("<QQQQI", *state, serializer, 3))
            mem.put_bytes(pending, b"\x7f\x80")
            mem.put_bytes(serializer, struct.pack("<QIB", vec, 0x1000400, 0))
            mem.put_bytes(vec, struct.pack("<3Q", 64, dst, 0))
            mem.put_bytes(address, data)
            mem.put_bytes(dst, b"\xcc"*64)
            mem.put_bytes(OUT, b"\xcc"*32)
            cpu.run(entry, {RDI: OUT, RSI: ACT, RDX: address})
            require(mem.bytes_at(address, 20) == data, "borrowed address")
            require(mem.bytes_at(OUT+24, 8) == b"\xcc"*8, "result guard")
            if fail:
                require(mem.bytes_at(OUT, 24) == struct.pack("<QQQ", HIGH, 1, 0xabc), ("error", hex(fail), mem.bytes_at(OUT, 24).hex()))
            else:
                require(mem.read(OUT, 8) == HIGH+4, "success")
            flushed = buffered and fail not in (writer.LENGTH, UINT)
            require(released == ([[pending, 2, 0]] if flushed else []), "release")
            require(mem.read(ACT, 8) == (HIGH if flushed else state[0]), "tuple state")
            want = b"\x93\x7f\xcc\x80" if flushed else b"\x93" if fail == UINT else b""
            if fail is None:
                want += b"\xd9\x2a0x" + data.hex().encode()
            require(mem.read(vec+16, 8) == len(want) and mem.bytes_at(dst, 64) ==
                    want.ljust(64, b"\xcc"), ("output", hex(entry), fail))
            require((HEX in cpu.seen) == (fail not in (writer.LENGTH, UINT)), "hex order")
            return dict(entry=entry, address=data.hex(), buffered=buffered, fail=fail,
                        output_hex=want.hex(), released=released, result=mem.read(OUT, 8))

        try:
            return oracle.evaluate(run)
        finally:
            oracle.rig.m.calls.pop(fail, None)
            oracle.rig.set_mode(True)

    results = []
    for entry in ADDRESSES:
        for data in (bytes(20), b"\xff"*20, bytes(range(20))):
            results.append(case(entry, data, False, None))
        for fail in (None, writer.LENGTH, UINT, STRING):
            results.append(case(entry, bytes(range(20)), True, fail))
    return results


def caller(image, funcs, address, previous, sym, tables):
    """Follow an existing, complete parent comparison using the new link's symbols."""
    (obj, section, size), = funcs[sym]
    body = obj.bytes(section)
    require(image.exact_fde(address) == (address, address+size) and
            sha(body) == previous["source_body_sha256"], "caller extent and bytes")
    table = obj.bytes(".gcc_except_table."+sym)
    require(table.hex() == previous["lsda_hex"] and
            table == read(image, tables[address], len(table)), "caller LSDA")
    fields = relocations(obj, section)
    for r, old in zip(fields, previous["relocations"], strict=True):
        require(all(r[k] == old[k] for k in ("offset", "kind", "addend", "value")), "parent field")
        r["destination"] = old["destination"]
    bind(body, read(image, address, size), address, fields)
    return fields


def extract(image, path, tables):
    funcs, _ = definitions(path)
    signer, = [r for r in json.loads((writer.PRIOR/"records.json").read_bytes())["records"]
               if r["start"] == INNER]
    parent, = json.loads((PREVIOUS/"records.json").read_bytes())["records"]
    _, _, sym = select(funcs, "7signing7recover17h", 1300, 26)
    root = caller(image, funcs, INNER, signer, sym, tables)
    call, = [r for r in root if r["destination"] == writer.WRITER]
    require(call["offset"] == 0x48 and "11write_named" in symbol(call), "writer reference")
    fields = caller(image, funcs, writer.WRITER, parent, symbol(call), tables)
    roles = [r for r in fields if r["destination"] in ADDRESSES]
    require([(r["offset"], r["destination"]) for r in roles] ==
            [(0x8e, writer.USER), (0xaa, writer.SIGNER)], "role order")
    require(symbol(roles[0]) == symbol(roles[1]), "shared Rust instantiation")
    sym = symbol(roles[0])
    obj, sec, _ = select(funcs, "17serialize_element", 357, 5, sym)
    body = obj.bytes(sec)
    require(".gcc_except_table."+sym not in obj.names, "element exception table")
    rows = []
    relative = image.relative()
    for va in ADDRESSES:
        _, end = image.exact_fde(va)
        require(end-va == len(body) and tables[va] is None, "target element extent and LSDA")
        target = read(image, va, len(body))
        refs = relocations(obj, sec)
        require([r["offset"] for r in refs] == list(EDGES), "element fields")
        for r in refs:
            kind, dest, name = EDGES[r["offset"]]
            require((r["kind"], r["value"], r["addend"]) == (kind, 0, -4) and
                    name in symbol(r), "operand type and symbol")
            r["destination"] = dest
            if kind == 9:
                require(relative[dest] == (FREE if dest == 0x64df4a0 else HEX), "indirect target")
                dest = relative[dest]
            r["callee"] = edge(image, dest)
        bind(body, target, va, refs)
        comparison = byte_progress.compare(body, target, refs)
        require(comparison["relocation_qualified"], "element mismatch")
        for r in refs:
            r["destination"] += 1
            reject(bind, body, target, va, refs)
            r["destination"] -= 1
        mask = {r["offset"]+i for r in refs for i in range(4)}
        for pos in range(len(body)):
            if pos not in mask:
                bad = bytearray(body)
                bad[pos] ^= 1
                reject(bind, bad, target, va, refs)
        rows.append(dict(start=va, end=end, target_hex=target.hex(), symbol=sym,
                         source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(target),
                         relocations=refs, comparison=comparison))
    # Reproduce the earlier five unequal extents. Save the additional string
    # writer mismatch, and compare the existing hex conversion separately.
    gaps = json.loads((PREVIOUS/"helpers.json").read_bytes())["unequal_extents"]
    for old in gaps:
        va = old["start"]
        if va in ADDRESSES:
            require(len(old["source_hex"]) == 810 and sum("to_hex_raw" in symbol(r)
                    for r in old["relocations"]) == 2, "bare H160 comparison")
            continue
        calls = {symbol(r) for r in fields if r["destination"] == va}
        child_sym, = calls
        (child, name, length), = funcs[child_sym]
        require(child.bytes(name).hex() == old["source_hex"] and
                read(image, va, image.fde_ends[va]-va).hex() == old["target_hex"], "prior mismatch")
    (child, name, length), = funcs[symbol(refs[-1])]
    want = read(image, STRING, image.fde_ends[STRING]-STRING)
    require((length, len(want)) == (1307, 1270), "write_str extents")
    mismatch = dict(start=STRING, source_hex=child.bytes(name).hex(), target_hex=want.hex(),
                    relocations=relocations(child, name))
    impl, = path.glob("signing.impl_serde-*.rcgu.o")
    obj = Object(impl)
    name = ".text."+symbol(refs[-2])
    hex_body = obj.bytes(name)
    hex_refs = relocations(obj, name)
    hex_target = read(image, HEX, image.fde_ends[HEX]-HEX)
    check = byte_progress.compare(hex_body, hex_target, hex_refs)
    require(len(hex_body) == 398 and len(hex_refs) == 15 and check["relocation_qualified"],
            "hex dependency outside relocation fields")
    return body, dict(target_sha256=SHA, records=rows, signer_call=call, writer_calls=roles,
                      string_mismatch=mismatch, hex_helper=dict(source_hex=hex_body.hex(),
                      target_hex=hex_target.hex(), relocations=hex_refs, comparison=check))


def main():
    image = model.load_image(expected=SHA)
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    tables = {f["start"]: f["lsda"] for f in fdes if f["start"] in (*ADDRESSES, INNER, writer.WRITER)}
    first, second = [extract(image, BUILD/str(i), tables) for i in (1, 2)]
    require(first == second, "two builds disagree")
    body, evidence = first
    evidence["probes"] = probe(image)
    require(writer.probe(image) == json.loads((PREVIOUS/"records.json").read_bytes())["writer_cases"],
            "parent cases")
    print(HERE.name, SHA)
    for name, text in (("rebuilt.hex", body.hex()+"\n"), ("records.json", json.dumps(evidence, indent=2, sort_keys=True)+"\n")):
        path = HERE/name
        if sys.argv[1:] == ["--write"]:
            path.write_text(text)
        require(portable(text) == portable(path.read_text()), "stale "+name)
        print(name, sha(path.read_bytes()))
    for row in evidence["records"]:
        print(hex(row["start"]), row["comparison"]["raw_equal_bytes"], "/357 raw,",
              "337/337 outside five fields, 357/357 rebound")
    print("Two links, 1300-byte signer, 702-byte writer, 14 element and six writer probes")
    print("Rejected 674 mutations and 10 shifted destinations. Five earlier mismatches reproduced.")
    print("write_str 1307 vs 1270. to_hex_raw 338/338 outside 15 fields. No helper credit.")
    if sys.argv[1:] != ["--write"]:
        writer.entries.BUILD = BUILD
        writer.entries.main()


if __name__ == "__main__":
    main()
