# SPDX-License-Identifier: MIT
"""Static, root-relative verifier for RE-012 #3927. No linking or execution."""
import hashlib
import json
import mmap
import os
from pathlib import Path
from struct import iter_unpack, pack_into, unpack_from
import subprocess
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path("work/i3927-pair-a").resolve()
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ("rustc +1.95.0 --edition=2024 --crate-type=lib --emit=obj "
         "-C symbol-mangling-version=v0 -C opt-level=3 -C panic=unwind "
         "-C codegen-units=1 -C relocation-model=static -C overflow-checks=yes").split()
A, B = 0x2accee0, 0x2ad0db0
# Incoming calls, independent job and timed calls in the same parent.
SPECS = {
    0x2aac810: ("outer<463>", [0x2acff5e], 0x2acff1e, 0x2ad07bc),
    0x2aace80: ("outer<463>", [0x2ad3f86], 0x2ad3f46, 0x2ad47c9),
    0x2aace10: ("outer<461>", [0x2ad0068, 0x2ad4090], 0x2ad0025, 0x2acfee4),
    0x2a9fee0: ("checks", [0x2ad007a, 0x2ad40a2], 0x2ad404d, 0x2ad3f0f),
}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sections(data):
    require(data[:6] == b"\x7fELF\x02\x01" and data[18:20] == b">\0", "ELF64 LE AMD64")
    off, = unpack_from("<Q", data, 40)
    size, count, names = unpack_from("<HHH", data, 58)
    rows = [unpack_from("<IIQQQQIIQQ", data, off+i*size) for i in range(count)]
    strings = rows[names][4]
    return {data[strings+n:data.find(b"\0", strings+n)].decode(): (va, pos, length, i)
            for i, (n, _, _, va, pos, length, *_) in enumerate(rows)}


def section(data, sec, key):
    _, pos, size, _ = sec[key]
    return data[pos:pos+size]


def compile_glue():
    WORK.mkdir(parents=True, exist_ok=True)
    os.environ["TMPDIR"] = str(WORK)
    objects = []
    for name in ("first.o", "second.o"):
        path = WORK / name
        subprocess.run(FLAGS + ["probe.rs", "-o", str(path)], cwd=HERE, check=True)
        objects.append(path.read_bytes())
    data = objects[0]
    require(data == objects[1], "repeat build differs")
    sec = sections(data)
    strings = section(data, sec, ".strtab")
    symbols = list(iter_unpack("<IBBHQQ", section(data, sec, ".symtab")))
    mangled = [strings[n:strings.index(b"\0", n)].decode() for n, *_ in symbols]
    names = subprocess.check_output(["c++filt", "-s", "rust", "-i", *mangled],
                                    text=True).splitlines()
    result = {}
    for label, *_ in SPECS.values():
        func = "core::ptr::drop_in_place::<probe::" + label + "::{closure#0}>"
        i = names.index(func)
        key = ".text." + mangled[i]
        code = section(data, sec, key)
        _, kind, _, index, start, length = symbols[i]
        require((kind & 15, index, start, length) == (2, sec[key][3], 0, len(code)), func)
        rel = []
        for pos, info, add in iter_unpack("<QQq", section(data, sec, ".rela"+key)):
            require((info & 0xffffffff, add, code[pos:pos+4]) == (4, -4, bytes(4)), "PLT32")
            rel.append((pos, names[info >> 32]))
        lsda = section(data, sec, ".gcc_except_table." + mangled[i])
        result[label] = func, code, rel, lsda
    print("repeat build identical", digest(data))
    return result, digest(data)


def frame(data, va):
    # Indexed lookup, then check the actual FDE's CIE, pc_begin and pc_range.
    hdr = 0xb9ea40
    require(data[hdr:hdr+4] == b"\x01\x1b\x03\x3b", "eh_frame_hdr")
    lo, hi = 0, unpack_from("<I", data, hdr+8)[0]
    while lo < hi:
        mid = (lo+hi)//2
        pc, ptr = unpack_from("<ii", data, hdr+12+8*mid)
        if hdr+pc < va:
            lo = mid+1
        else:
            hi = mid
    pc, ptr = unpack_from("<ii", data, hdr+12+8*lo)
    f = hdr+ptr
    length, cie, disp, n = unpack_from("<IIiI", data, f)
    c = f+4-cie
    require(hdr+pc == f+8+disp == va and 0xca6ed8 <= c < f < 0x1418254, "FDE start")
    require(data[c+8:c+14] == b"\x01zPLR\0" and data[c+23:c+25] == b"\x1b\x1b"
            and data[f+16] == 4, "zPLR pcrel sdata4")
    table = f+17+unpack_from("<i", data, f+17)[0]
    require(0x16c2c0 <= table < 0x4303f4 and 0x1419300 <= va < va+n <= 0x63f0a00, "bounds")
    code = data[va-4096:va-4096+n]
    return code, dict(fde=hex(f), raw_fde=data[f:f+4+length].hex(), end=hex(va+n),
                      lsda=hex(table), sha256=digest(code), file_offset=hex(va-4096))


def decode(code, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rows = {a: (m, o, code[a-va:a-va+n]) for a, n, m, o in md.disasm_lite(code, va)}
    require(sum(len(row[2]) for row in rows.values()) == len(code), "incomplete decode")
    return rows


def listing(rows):
    return [f"{a:#x} {raw.hex()} {m} {op}".rstrip() for a, (m, op, raw) in rows.items()]


def witnesses(data, sec):
    parents, calls, selected = {}, {}, set()
    rel = {a: d for a, t, d in iter_unpack("<QQq", section(data, sec, ".rela.dyn"))
           if t == 8 and a == 0x6447870}
    for va, loc, check, handle in [(A, 0x2acf6c5, 0x2acd021, 0x2ace58d),
                                    (B, 0x2ad36b5, 0x2ad0eee, 0x2ad25ab)]:
        code, parents[hex(va)] = frame(data, va)
        rows = decode(code, va)
        for site, addr in [(loc, 0x6447870), (check, 0x6055a3), (handle, 0x6056c8)]:
            m, op, raw = rows[site]
            require(m == "lea" and "rip" in op and
                    site+len(raw)+int.from_bytes(raw[-4:], "little", signed=True) == addr, "xref")
            selected.add(site)
        for a, (m, op, raw) in rows.items():
            if m == "call" and raw[0] == 0xe8:
                calls[a] = int(op, 16)
        for operand in ("edx, 0x98", "edx, 0xf00", "edx, 0xf70", "edx, 0xf10", "edx, 0xf80"):
            selected.add(next(a for a, (m, op, _) in rows.items() if (m, op) == ("mov", operand)))
        parents[hex(va)]["instructions"] = len(rows)
        parents[hex(va)]["sites"] = rows
    require(rel[0x6447870] == 0x445db6 and
            unpack_from("<QII", data, 0x6447870-8192+8) == (23, 224, 22), "Location")
    for addr, s in [(0x445db6, b"node/src/connections.rs"), (0x6055a3, b"connection_checks"),
                    (0x6056c8, b"handle_node_connection")]:
        require(data[addr:addr+len(s)] == s, s)
    for va, (_, sites, job, timed) in SPECS.items():
        require([a for a in calls if calls[a] == va] == sites, "incoming calls")
        selected.update(sites + [job, timed])
        # Independent check: the separately called timed destructor releases
        # the same job at +0x70 before its other fields.
        helper, _ = frame(data, calls[timed])
        first = decode(helper, calls[timed])
        require(first[calls[timed]+7][:2] == ("add", "rdi, 0x70") and
                first[calls[timed]+11][:2] == ("call", hex(calls[job])), "nested job")
        parents[hex(calls[timed])] = dict(first_call=listing(dict(list(first.items())[:6])))
    selected.update([0x2acddcd, 0x2ad1de8, 0x2ace69f, 0x2ad26bd, 0x2acd046, 0x2ad0f13])
    require(calls[0x2acddcd] == calls[0x2ad1de8] == 0x2ab9750, "stream")
    for va in (A, B):
        p = parents[hex(va)]
        rows = p.pop("sites")
        p["witnesses"] = listing({a: row for a, row in rows.items()
                                  if any(-16 <= a-x <= 7 for x in selected)})
    plt = 0x63f0a50
    slot = plt+6+unpack_from("<i", data, plt-4096+2)[0]
    require(data[plt-4096:plt-4096+2] == b"\xff\x25" and
            (slot, 6*2**32+7, 0) in iter_unpack("<QQq", section(data, sec, ".rela.plt")), "PLT")
    name = unpack_from("<I", section(data, sec, ".dynsym"), 6*24)[0]
    require(section(data, sec, ".dynstr")[name:].startswith(b"_Unwind_Resume\0"), "import")
    return calls, parents, plt


def compare(data, code, meta, va, compiled, calls, plt):
    label, sites, job, timed = SPECS[va]
    func, raw, rel, lsda = compiled[label]
    n = 463 if label == "outer<463>" else 461
    # Bind from outside the compared FDE. The repeated large layout has
    # two different link environments, selected by its incoming caller.
    bind = {f"probe::boundary::<probe::Job<{n}>>": calls[job],
            f"probe::boundary::<probe::Timed<{n}>>": calls[timed],
            "probe::boundary::<[u64; 19]>": calls[0x2acddcd], "_Unwind_Resume": plt}
    require(len(code) == len(raw) and len(rel) == 4+(label == "checks"), "extent/relocs")
    placed, records, fields = bytearray(raw), [], set()
    for pos, symbol in rel:
        dest = bind[symbol]
        require(raw[pos-1] in (0xe8, 0xe9) and not fields.intersection(range(pos, pos+4)), "rel32")
        fields.update(range(pos, pos+4))
        pack_into("<i", placed, pos, dest-4-(va+pos))
        records.append(dict(offset=pos, symbol=symbol, kind="R_X86_64_PLT32", addend=-4,
                            destination=hex(dest), encoded=placed[pos:pos+4].hex()))
    table = int(meta["lsda"], 16)
    actual = data[table:table+16]
    require(len(lsda) == 16 and lsda[:4] == bytes.fromhex("ffff010c"), "LSDA format")
    start, size, landing, action = lsda[8:12]
    require((start, size, action) == (rel[-2][0]-1, 5, 0) and
            raw[landing:landing+2] == b"\xc6\x83", "cleanup range")

    def matches(candidate, unwind):
        return candidate == code and unwind == actual

    require(matches(placed, lsda), "placed code or cleanup table differs")
    ins = decode(code, va)
    for r in records:
        op, arg, bs = ins[va+r["offset"]-1]
        require(op in ("jmp", "call") and len(bs) == 5 and arg == r["destination"], "edge")
    controls = 0
    for i in [7, *(p for p, _ in rel)]:
        bad = placed.copy()
        bad[i] ^= 1
        require(not matches(bad, lsda), "mutation survived")
        controls += 1
    corrupt = bytearray(lsda)
    corrupt[10] ^= 1
    require(not matches(placed, corrupt) and not matches(placed[:-1], lsda), "landing/truncation")
    raw_equal = sum(x == y for x, y in zip(raw, code))
    print(f"{va:#x} raw={raw_equal}/{len(code)} outside={len(code)-len(fields)} "
          f"placed={len(code)} LSDA={len(lsda)} controls={controls+2}")
    return dict(**meta, start=hex(va), length=len(code), callers=list(map(hex, sites)),
                job_witness=hex(job), timed_witness=hex(timed), symbol=func,
                unlinked=raw.hex(), placed=placed.hex(), target=listing(ins),
                raw_equal=raw_equal, outside_equal=len(code)-len(fields), relocations=records,
                lsda_hex=lsda.hex(), cleanup=hex(va+landing), rejected=controls+2)


def base_check(rows):
    registry = json.loads(Path("research/byte-windows.json").read_bytes())
    require(registry["targets"]["node115"]["sha256"] == SHA, "registry identity")
    intervals = [(int(r["start"], 16), int(r["end"], 16)) for r in rows]
    def check(part):
        for r in part["windows"]:
            if r["target"] == "node115":
                require(all(r["end"] <= a or b <= r["start"] for a, b in intervals), r["id"])
    check(registry)
    for path in registry["shards"]:
        check(json.loads(Path(path).read_bytes()))
    print("base registry: inline and", len(registry["shards"]), "shards, no overlaps")


def main():
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        require(digest(data) == SHA, "target digest")
        print("RE-012 #3927 node-runtime Linux x86-64 #115", SHA)
        sec = sections(data)
        require(sec[".text"][:3] == (0x1419300, 0x1418300, 0x4fd7700), ".text")
        calls, parents, plt = witnesses(data, sec)
        built, objsha = compile_glue()
        rows = [compare(data, *frame(data, va), va, built, calls, plt) for va in SPECS]
        require(rows[0]["unlinked"] == rows[1]["unlinked"] and
                rows[0]["placed"] != rows[1]["placed"], "wrong twin must differ")
        # Try a genuine, same-size control: use the second caller's
        # witnessed bindings on the first twin at its own link address.
        wrong = calls.copy()
        for i in (2, 3):
            wrong[SPECS[0x2aac810][i]] = calls[SPECS[0x2aace80][i]]
        try:
            compare(data, *frame(data, 0x2aac810), 0x2aac810, built, wrong, plt)
        except ValueError as exc:
            require(str(exc) == "placed code or cleanup table differs", "wrong rejection")
        else:
            raise ValueError("swapped helper pair survived")
        print("same-layout helper swap rejected")
        if "--base" in sys.argv:
            base_check(rows)
        totals = {key: sum(r[key] for r in rows)
                  for key in ("length", "raw_equal", "outside_equal", "rejected")}
        totals.update(swapped_pair_rejected=True, windows=len(rows), placed_equal=totals["length"],
                      relocations=sum(len(r["relocations"]) for r in rows))
        print(totals)
        results = dict(target=SHA, rust=digest((HERE/"probe.rs").read_bytes()), flags=FLAGS,
                       object=objsha, parents=parents, rows=rows, totals=totals)
        out = (json.dumps(results, indent=2, sort_keys=True)+"\n").encode()
        (WORK/"records.json").write_bytes(out)
        if "--generate" not in sys.argv:
            require(out == (HERE/"records.json").read_bytes(), "records drift")
        print("records", digest(out))


if __name__ == "__main__":
    main()
