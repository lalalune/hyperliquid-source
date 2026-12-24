"""Withhold four cleanup bodies and place the archived read timer drop sections."""
import hashlib
import json
import mmap
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

from verify import HERE, SHA, check, cs, fde, lsda, rip

FRAME = Path("research/work-items/RE-012-node115-frame-read")
SLEEP = 0x2c8b730
# For each independent cleanup path, list the call sites in control-flow order.
PATHS = {0x2cafc09: (0x2cb1ac9, 0x2cb1aee, 0x2cb1afe),
         0x2cb0959: (0x2cb1b56, 0x2cb1b2c, 0x2cb1b3f)}
SOURCES = {0x2c91ef0: 0x5a462f0, 0x2c92270: 0x5a466a0,
           0x2c92940: 0x5a47120, 0x2c92e50: 0x5a47790}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(m):
    check(digest(m) == SHA, "target")
    elf = ELFFile(m)
    text, eh, gx = [elf.get_section_by_name(s) for s in (".text", ".eh_frame", ".gcc_except_table")]
    td = text["sh_offset"] - text["sh_addr"]
    ehdata, gxdata = eh.data(), gx.data()
    required = set(SOURCES) | set(SOURCES.values()) | {SLEEP, 0x2cad9b0, 0x2ca0790}
    bounds, exception = {}, {}
    with Path("work/index/node-115-fde.tsv").open() as stream:
        next(stream)
        for line in stream:
            if int(line.split("\t", 1)[0], 16) in required:
                rec = fde(ehdata, eh["sh_addr"], line.rstrip().split("\t"))
                start = int(rec["start"], 16)
                bounds[start] = rec
                exception[start] = lsda.decode_lsda(gxdata, int(rec["lsda"], 16), gx["sh_addr"])
    check(set(bounds) == required, "missing FDE")

    def decoded(a):
        data = m[a + td:a + td + bounds[a]["length"]]
        seq = list(cs.disasm(data, a))
        check(sum(i.size for i in seq) == len(data), "incomplete FDE")
        return {i.address: i for i in seq}

    # Follow the two pads until the branch following the second wrapper call.
    reader = decoded(0x2cad9b0)
    paths = {}
    for site, calls in PATHS.items():
        row, = [row for row in exception[0x2cad9b0]["call_sites"]
                if row["start_offset"] <= site - 0x2cad9b0 < row["start_offset"] + row["byte_length"]]
        pc = 0x2cad9b0 + int(row["landing_pad"], 16)
        path, observed = [], []
        while len(path) < 32:
            i = reader[pc]
            path.append([hex(pc), i.bytes.hex(), i.mnemonic, i.op_str])
            if i.mnemonic == "call":
                observed.append((pc, int(i.op_str, 16)))
            elif i.mnemonic not in ("mov", "jmp"):
                raise ValueError("unexpected cleanup flow")
            if len(observed) == 3:
                break
            pc = int(i.op_str, 16) if i.mnemonic == "jmp" else pc + i.size
        check(tuple(a for a, _ in observed) == calls, "cleanup call sequence")
        dests = [dest for _, dest in observed]
        check(dests == ([SLEEP, 0x2c92270, 0x2c91ef0] if site == 0x2cafc09
                        else [SLEEP, 0x2c92e50, 0x2c92940]), "wrong wrappers")
        paths[hex(site)] = path

    # All six predictions per body come from a physically separate destructor.
    sleep = decoded(SLEEP)
    references = []
    for i in sleep.values():
        if i.mnemonic == "call" or (i.mnemonic == "jmp" and int(i.op_str, 16) >= SLEEP + bounds[SLEEP]["length"]):
            refs = rip(i) if i.op_str.startswith("qword") else int(i.op_str, 16)
            references.append((i, refs))
    check([v for _, v in references] == [0x64dfdc8, 0x64dfdb8, 0x2ca0790,
                                        0x2ca0790, 0x63f0a50, 0x64df4c0], "sleep cleanup edges")
    bindings = [references[k] for k in (0, 1, 2, 3, 5, 4)]
    slots = {0x64dfdc8: 0x5ce8da0, 0x64dfdb8: 0x5ce86d0, 0x64df4c0: 0x1680cab}
    rel = elf.get_section_by_name(".rela.dyn")
    found = [(o, kind, addr) for o, kind, addr in struct.iter_unpack("<QQq", rel.data()) if o in slots]
    check(sorted(found) == sorted((o, 8, addr) for o, addr in slots.items()), "slot drift")
    plt = elf.get_section_by_name(".plt")
    va = references[4][1]
    fileoff = va + plt["sh_offset"] - plt["sh_addr"]
    jump = next(cs.disasm(m[fileoff:fileoff + 6], va))
    check(jump.mnemonic == "jmp", "PLT stub")
    slot = rip(jump)
    imported, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                 if r["r_offset"] == slot and r["r_info_type"] == 7]
    check(elf.get_section_by_name(".dynsym").get_symbol(imported["r_info_sym"]).name == "_Unwind_Resume",
          "wrong PLT import")
    data, archive = (FRAME / "records.json").read_bytes(), (FRAME / "rebuilt.hex").read_bytes()
    check(digest(data) == "e69ff1e6bbfe85a91c6a7ba6aa4cd093a9febbfcb37806a59834124601815df8", "records drift")
    check(digest(archive) == "ba720e7fda68833318b61e0df5f72fba4b06137f54fc95683ca5cebfeea430f5", "source drift")
    pool = bytes.fromhex(archive.decode())
    sources = {r["start"]: r for r in json.loads(data)["records"]}
    result = {}
    for target, old in SOURCES.items():
        src = sources[old]
        n, start = src["source_size"], src["source_offset"]
        body = pool[start:start + n]
        check(digest(body) == src["source_body_sha256"] and len(body) == bounds[target]["length"], "source")
        fields = src["relocations"]
        check([r["kind"] for r in fields] == [9, 9, 4, 4, 9, 4], "field kinds")
        placed, masks, log = bytearray(body), set(), []
        for r, (i, ref) in zip(fields, bindings, strict=True):
            offset = r["offset"]
            check(r["addend"] == -4 and body[offset:offset + 4] == bytes(4), "nonzero RELA")
            opcode = b"\xe8" if r["kind"] == 4 else b"\xff\x15"
            check(body[offset - len(opcode):offset] == opcode, "wrong call encoding")
            displacement = ref + r["addend"] - (target + offset)
            struct.pack_into("<i", placed, offset, displacement)
            masks.update(range(offset, offset + 4))
            log.append(dict(**r, witness=hex(i.address), witness_bytes=i.bytes.hex(), referent=hex(ref),
                            displacement=displacement))
        # First read of the held-out body after all six fields were predicted.
        expected = m[target + td:target + td + n]
        check(placed == expected and len(masks) == 24, "placement mismatch")
        check(exception[target]["call_site_table_bytes_hex"] == exception[old]["call_site_table_bytes_hex"],
              "LSDA table differs from the archived source's RPC instance")
        for i in range(n):
            bad = bytearray(placed)
            bad[i] ^= 1
            check(bad != expected, "undetected bit")
        for field in log:
            bad = bytearray(placed)
            struct.pack_into("<i", bad, field["offset"], field["displacement"] + 8)
            check(bad != expected, "undetected relocation")
        swapped = bytearray(placed)
        for field in log[2:4]:
            struct.pack_into("<i", swapped, field["offset"], 0x2abc7e0 - target - field["offset"] - 4)
        check(swapped != expected, "listener timer substitution")
        result[hex(target)] = dict(fde=bounds[target], source_instance=hex(old), symbol=src["symbol"],
                                   source_offset=start, raw_sha256=digest(body), placed_sha256=digest(placed),
                                   placed=placed.hex(), raw_equal=sum(a == b for a, b in zip(body, expected)),
                                   fixed_equal=n - len(masks), placed_equal=n, fields=log,
                                   lsda_site_bytes=exception[target]["call_site_table_bytes_hex"],
                                   controls=dict(single_bit=n, shifted=len(log), listener_substitution=1))
    totals = {k: sum(r[k] for r in result.values()) for k in ("raw_equal", "fixed_equal", "placed_equal")}
    return dict(target_sha256=SHA, paths=paths, sleep=bounds[SLEEP], timer=bounds[0x2ca0790],
                slots={hex(k): hex(v) for k, v in slots.items()}, unwind_resume_slot=hex(slot),
                comparisons=result, totals=totals)


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as m:
        actual = compare(m)
    content = json.dumps(actual, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--record"]:
        (HERE / "drops.json").write_text(content)
    check((HERE / "drops.json").read_text() == content, "cleanup comparison differs")
    print("RE-012 #3911", SHA, "4 FDEs, 24 predicted fields,", actual["totals"], "574 controls")
