"""Static Rayon deficit cleanup comparison for node #115. MIT."""
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parents[1]/"RE-007-node115-margin-folds/fold-unwind"))
from check import Image, decode, require, v

placement = json.loads((here.parent/"consumer-placement/result.json").read_text())


def object_table(directory, name):
    config = here.parent.with_name("RE-007-node115-risk-deficit-" + name)
    item, = json.loads((config/"packet.json").read_text())["windows"]
    matches = []
    for p in sorted(directory.glob("release/deps/recon-*.recon.*-cgu.*.rcgu.o")):
        with p.open("rb") as f:
            elf = ELFFile(f)
            for s in elf.iter_sections():
                if not s.name.startswith(".text.") or not all(k in s.name for k in item["symbol"]):
                    continue
                require(s.data().hex() == placement[name]["raw"], "object bytes")
                lsda = ".gcc_except_table." + s.name[6:]
                rel = elf.get_section_by_name(".rela.eh_frame")
                sym = elf.get_section(rel["sh_link"])
                fields = {}
                for r in rel.iter_relocations():
                    symbol = sym.get_symbol(r["r_info_sym"])
                    if symbol["st_info"]["type"] == "STT_SECTION":
                        key = elf.get_section(symbol["st_shndx"]).name
                        if key in (s.name, lsda):
                            require(r["r_info_type"] == 2 and not r["r_addend"], "PC32")
                            require(key not in fields, "duplicate")
                            fields[key] = r["r_offset"]
                off = fields[s.name]
                frame = elf.get_section_by_name(".eh_frame").data()
                require(fields[lsda] == off+9 and frame[off+8] == 4 and
                        struct.unpack_from("<I", frame, off+4)[0] == len(s.data()), "FDE link")
                matches.append(elf.get_section_by_name(lsda).data())
    table, = matches
    return table


def route(table, code, end, expected):
    require(table[:3] == b"\xff\xff\x01" and len(table) == table[3]+4, "LSDA")
    start = min(code)
    it = iter(table[4:])

    def leb(first):
        n, shift = first & 127, 7
        while first & 128:
            first = next(it)
            n |= (first & 127) << shift
            shift += 7
        return n

    mapping = {}
    rows = []
    for first in it:
        lo = start + leb(first)
        hi = lo + leb(next(it))
        pad = leb(next(it))
        require(not leb(next(it)) and lo in code and (hi in code or hi == end), "action")
        require(not pad or start+pad in code, "pad")
        rows.append([hex(lo), hex(hi), hex(start+pad) if pad else None])
        for a, i in code.items():
            if i.mnemonic == "call" and lo <= a+i.size-1 < hi:
                require(a not in mapping, "overlap")
                mapping[a] = pad
    require(mapping == {a: expected.get(a-start, 0) for a, i in code.items()
                        if i.mnemonic == "call"}, "ownership")
    return rows, {hex(a): hex(start+p) if p else None for a,p in mapping.items()}


def walk(code, pc, branches, frees):
    trace, released = [], []
    while len(trace) < 40:
        i = code[pc]
        trace.append(hex(pc))
        pc += i.size
        if i.mnemonic in ("je", "jne"):
            require(i.address in branches, "unknown condition")
            if branches[i.address]:
                pc = i.operands[0].imm
        elif i.mnemonic == "call":
            if i.bytes[0] == 0xe8:
                require(i.operands[0].imm == 0x63f0a50, "resume")
                return dict(trace=trace, released=released)
            require(i.bytes[:2] == b"\xff\x15" and pc+i.disp == 0x64df4a0, "free")
            released.append(frees[i.address])
        else:
            require(i.mnemonic in ("mov", "test", "shl", "lea", "add", "xor"), "path")
    raise ValueError("unterminated cleanup")


def run(name, paths, img):
    record = placement[name]
    start = int(record["start"], 16)
    f = img.frames[start]
    body = img.read(".text", start, f["end"]-start)
    require(body.hex() == record["placed"], "placed Rust")
    code = decode(body, start)
    table = img.table(f["lsda"])
    tables = [object_table(path, name) for path in paths]
    require(tables == [table, table], "raw LSDA")
    outer = name == "consume"
    expected = {0x40: 0x66} if outer else {0xb2: 0xc0}
    rows, calls = route(table, code, f["end"], expected)
    require(len(calls) == (4 if outer else 7), "call count")
    # Redirect to a real instruction past the exception save.
    bad = bytearray(table)
    bad[6 if outer else 12] += 3
    try:
        route(bad, code, f["end"], expected)
    except ValueError as err:
        require(str(err) == "ownership", "wrong rejection")
    else:
        raise ValueError("redirect accepted")
    for i in range(len(table)):
        require(v.flip(table, i) != tables[0], "flip")
    cases = {}
    for acc in (False, True):
        for incoming in ((False,) if outer else (False, True)):
            if outer:
                case = walk(code, 0x442dbe6, {0x442dbf1: not acc}, {0x442dc02: "acc"})
            else:
                case = walk(code, 0x35c32c0, {0x35c32c6: incoming, 0x35c32ce: acc,
                            0x35c32f8: not acc}, {0x35c32ec: "incoming", 0x35c3308: "acc"})
            require(case["released"] == ["incoming"]*incoming + ["acc"]*acc, "release order")
            cases[f"acc={int(acc)} incoming={int(incoming)}"] = case
    return dict(frame=f, source=[x.hex() for x in tables], target=table.hex(), rows=rows,
                calls=calls, cases=cases, rejected_redirect=bad.hex(), flips=len(table),
                instructions=[f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for a,i in code.items()])


if __name__ == "__main__":
    img = Image(v.ROOT/v.NODE)
    require(v.digest(img.img) == placement["target"] == v.SHA, "digest")
    result = dict(target=v.SHA)
    for n in ("consume", "collect"):
        dirs = [Path(prefix+n).resolve() for prefix in sys.argv[1:]]
        require(len(set(dirs)) == 2, "two builds")
        result[n] = run(n, dirs, img)
    print(json.dumps(result, indent=2, sort_keys=True))
