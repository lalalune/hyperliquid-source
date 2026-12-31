"""#115 nested signature tuple. Static writer tests and independent Rust links."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
PRIOR = HERE.with_name("RE-010-node115-action-signer-entry")
sys.path.insert(0, str(PRIOR))
import entries
from entries import ACT, OUT, RDI, RSI, RDX, RAX, INNER, SHA, model, require, signing, rmp
from compare_entries import definitions, relocations, select, edge
from linked import bind, read, reject, resume, sha, symbol, portable
import byte_progress

BUILD = entries.BUILD.parent/"inner-proof"
WRITER = 0x41d4870
LENGTH, USER, SIGNER, ACTION, END = 0x3d50270, 0x41d3a50, 0x41d1a60, 0x36b1600, 0x41d3f60
ORDER = (LENGTH, USER, SIGNER, ACTION, END)
EDGES = {
    0x4c: (LENGTH, "write_array_len"), 0x8e: (USER, "17serialize_element"),
    0xaa: (SIGNER, "17serialize_element"), 0xd3: (ACTION, "9serialize"),
    0x12c: (0x635de30, "_rjem_sdallocx"), 0x139: (0x36b1570, "9serialize"),
    0x157: (LENGTH, "write_array_len"), 0x19e: (0x3d517e0, "write_uint"),
    0x1d1: (0x635de30, "_rjem_sdallocx"), 0x1f0: (0x141e080, "grow_one"),
    0x235: (END, "3end"), 0x2b2: (0x635de30, "_rjem_sdallocx"),
    0x2ba: (0x63f0a50, "_Unwind_Resume"),
}


def probe(image):
    oracle = signing.Oracle(image)
    vec, buf = ACT+512, model.HEAP_BASE+0x200000
    addresses = bytes(range(21, 61))
    record = addresses + struct.pack("<Q", rmp.CHILD)
    addr = lambda x: b"\xd9\x2a0x" + x.hex().encode()
    parts = [b"\x93", addr(addresses[:20]), addr(addresses[20:]), b"\x81\xa4type\xa4noop", b""]
    child = rmp.native(next(rmp.inputs()))[1]
    high = 1 << 63

    def case(fail):
        def run(cpu, mem):
            # A synthetic error replaces exactly one callee. All preceding
            # elements are written by the instruction model over the #115 FDEs.
            marker = struct.pack("<QQQ", high+1, 0xabc, 0xdef)
            want = marker
            if fail is not None:
                cpu.real = cpu.real - {fail}
                if fail == LENGTH:
                    want = struct.pack("<QQQ", high, 1, 0xabc)

                def inject(machine):
                    dest = machine.regs[RDI]
                    mem.put_bytes(dest, marker if fail != LENGTH else want[8:])
                    machine.regs[RAX] = dest

                cpu.calls[fail] = inject
            mem.put_bytes(ACT, record)
            mem.put_bytes(rmp.CHILD, child)
            mem.put_bytes(OUT, b"\xcc"*32)
            mem.put_bytes(vec, struct.pack("<3Q", 256, buf, 0))
            mem.put_bytes(buf, b"\xcc"*256)
            result = cpu.run(WRITER, {RDI: OUT, RSI: vec, RDX: ACT})
            require(result == OUT and mem.bytes_at(OUT+24, 8) == b"\xcc"*8, "result extent")
            require(mem.bytes_at(ACT, len(record)) == record and mem.bytes_at(rmp.CHILD, 240) == child,
                    "borrowed tuple")
            if fail is None:
                require(mem.read(OUT, 8) == high+4 and set(ORDER) <= cpu.seen, "complete tuple")
                count = 5
            else:
                count = ORDER.index(fail)
                require(mem.bytes_at(OUT, 24) == want, ("failure mapping", hex(fail)))
                require(not (set(ORDER[count+1:]) & cpu.seen), "continued after failure")
            prefix = b"".join(parts[:count])
            require(mem.read(vec+16, 8) == len(prefix) and mem.bytes_at(buf, 256) ==
                    prefix + b"\xcc"*(256-len(prefix)), ("prefix", fail, mem.read(vec+16, 8)))
            return dict(failure_site=fail, bytes_hex=prefix.hex(), result_hex=mem.bytes_at(OUT, 24).hex())
        return oracle.evaluate(run)

    results = []
    for fail in (None, *ORDER):
        oracle.rig.m.seen.clear()
        results.append(case(fail))
        if fail is not None:
            del oracle.rig.m.calls[fail]
            oracle.rig.set_mode(True)
    return results

def extract(image, directory, tables):
    funcs, _ = definitions(directory)
    obj, name, sym = select(funcs, "7signing7recover17h", 1300, 26)
    previous, = [r for r in json.loads((PRIOR/"records.json").read_text())["records"]
                 if r["start"] == INNER]
    prior_bytes = bytes.fromhex((PRIOR/"rebuilt.hex").read_text())
    start = previous["source_offset"]
    require(obj.bytes(name) == prior_bytes[start:start+1300] and
            image.exact_fde(INNER) == (INNER, INNER+1300), "caller body")
    caller = relocations(obj, name)
    for r, old in zip(caller, previous["relocations"], strict=True):
        require(all(r[key] == old[key] for key in ("offset", "kind", "addend", "value")),
                "caller fields")
        if r["kind"] != 2:
            require(symbol(r).split(".llvm.")[0] == symbol(old).split(".llvm.")[0], "caller symbols")
        r["destination"] = old["destination"]
    bind(obj.bytes(name), read(image, INNER, 1300), INNER, caller)
    lsda = obj.bytes(".gcc_except_table."+sym)
    require(lsda.hex() == previous["lsda_hex"] and lsda == read(image, tables[INNER], len(lsda)),
            "caller LSDA")
    call, = [r for r in caller if r["destination"] == WRITER]
    require((call["kind"], call["offset"]) == (4, 0x48) and "11write_named" in symbol(call),
            "caller to writer")
    (obj, name, n), = funcs[symbol(call)]
    body = obj.bytes(name)
    _, end = image.exact_fde(WRITER)
    require(n == len(body) == end-WRITER == 702, "writer extent")
    fields = relocations(obj, name)
    require([r["offset"] for r in fields] == list(EDGES), "writer edges")
    target = read(image, WRITER, n)
    gaps = {}
    for r in fields:
        pos = r["offset"]
        dest, pattern = EDGES[pos]
        require(pattern in symbol(r) and r["value"] == 0 and r["addend"] == -4, "reference")
        if dest in (0x635de30, 0x141e080):
            slot = 0x64df4a0 if dest == 0x635de30 else 0x64df688
            require(r["kind"] == 9 and image.relative()[slot] == dest, "heap slot")
            r["destination"] = slot
        else:
            require(r["kind"] == 4, "direct call")
            r["destination"] = dest
        if dest == 0x63f0a50:
            r["slot"] = resume(image)
            continue
        r["callee"] = edge(image, dest)
        if r["kind"] == 4:
            (child, sec, length), = funcs[symbol(r)]
            actual = read(image, dest, r["callee"]["end"]-dest)
            require(length != len(actual), "recheck improved helper")
            gaps[dest] = dict(start=dest, symbol=symbol(r), source_hex=child.bytes(sec).hex(),
                              target_hex=actual.hex(), relocations=relocations(child, sec))
    require(len(gaps) == 7, "helper inventory")
    bind(body, target, WRITER, fields)
    comparison = byte_progress.compare(body, target, fields)
    require(comparison["relocation_qualified"], "writer")
    for r in fields:
        r["destination"] += 1
        reject(bind, body, target, WRITER, fields)
        r["destination"] -= 1
    mask = {r["offset"]+i for r in fields for i in range(4)}
    for i in range(n):
        if i not in mask:
            mutated = bytearray(body)
            mutated[i] ^= 1
            reject(bind, mutated, target, WRITER, fields)
    table = obj.bytes(".gcc_except_table."+symbol(call))
    require(len(table) == 36 and read(image, tables[WRITER], len(table)) == table, "writer LSDA")
    row = dict(start=WRITER, end=end, source_offset=0, symbol=symbol(call), target_body_sha256=sha(target),
               source_body_sha256=sha(body), target_hex=target.hex(), comparison=comparison,
               lsda=tables[WRITER], lsda_hex=table.hex(), relocations=fields)
    return row, body, list(gaps.values()), caller


def main():
    image = model.load_image(expected=SHA)
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    tables = {r["start"]: r["lsda"] for r in fdes if r["start"] in (INNER, WRITER)}
    left, right = [extract(image, BUILD/str(i), tables) for i in (1, 2)]
    require(left == right, "build repeatability")
    row, body, gaps, caller = left
    cases = probe(image)
    outputs = {
        "rebuilt.hex": body.hex()+"\n",
        "records.json": json.dumps(dict(target_sha256=SHA, records=[row], caller_relocations=caller,
                                        writer_cases=cases), indent=2, sort_keys=True)+"\n",
        "helpers.json": json.dumps(dict(target_sha256=SHA, unequal_extents=gaps), indent=2, sort_keys=True)+"\n",
    }
    print(HERE.name, SHA)
    for filename, raw in outputs.items():
        file = HERE/filename
        if sys.argv[1:] == ["--write"]:
            file.write_text(raw)
        require(portable(raw) == portable(file.read_text()), "stale "+filename)
        print(filename, sha(file.read_bytes()))
    print("Two links, 1300-byte caller, writer", row["comparison"]["raw_equal_bytes"], "/ 702 raw,",
          "650 / 650 outside 13 fields, 36 LSDA bytes")
    print("Rejected 650 code mutations and 13 shifted bindings")
    print("Wire lengths after success and five injected failures",
          [len(r["bytes_hex"])//2 for r in cases])
    for r in gaps:
        print("Unmatched", hex(r["start"]), len(r["source_hex"])//2, "vs", len(r["target_hex"])//2)
    if sys.argv[1:] != ["--write"]:
        entries.BUILD = BUILD
        entries.main()


if __name__ == "__main__":
    main()
