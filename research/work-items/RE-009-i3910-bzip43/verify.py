"""Static #115 BZip2 read path, source-linked controls and fixture checks."""
import argparse
import bz2
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
PRIOR = WORK / "RE-009-i3910-blocks41"
LINK = WORK / "RE-002-node115-bzip2-c-link"
DB = Path("src/node115-db")
VENDOR = DB / "vendor/bzip2-sys-0.1.13+1.0.8/bzip2-1.0.8"
SOURCE = DB / "src/block_reader/block_contents/bzip2.rs"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRAPPER = 0x616c010
C_FUNCTIONS = {
    0x630d080: "BZ2_bzDecompressInit",
    0x630d190: "BZ2_indexIntoF",
    0x630d1f0: "BZ2_bzDecompress",
    0x630e1d0: "BZ2_bzDecompressEnd",
    0x63186b0: "BZ2_hbCreateDecodeTables",
    0x6318940: "BZ2_decompress",
}
DIRECT = {
    0x616c34c: 0x5d8b3c0, 0x616c39b: 0x61cf670,
    0x616c528: 0x630d080, 0x616c58b: 0x630d1f0, 0x616c5a8: 0x630e1d0,
    0x616ca0a: 0x61bd4f0, 0x616cb32: 0x630e1d0, 0x616cc45: 0x63f0a60,
    0x616cdfa: 0x630d1f0, 0x616ce17: 0x630e1d0, 0x616cf44: 0x63f0a60,
    0x630d401: 0x6318940, 0x631a220: 0x63186b0, 0x631bc60: 0x630d190,
}
spec = importlib.util.spec_from_file_location("blocks41", PRIOR / "verify.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def at(target, section, start, length):
    s = target.secs[section]
    d = start - s["address"]
    require(0 <= d <= s["size"] - length, f"{section} {start:#x}")
    begin = s["offset"] + d
    return target.data[begin:begin+length]


def reads(target):
    # Add the actual Status constructor to the prior route. It is a C2
    # definition aliasing the constructor called by its C1 symbol.
    prior.ROOTS[0x61cf670] = "StatusC2"
    files, roots, calls, excerpts, ops, group, fields = prior.code(target)
    dispatch = prior.dispatch(target, ops, group)
    receivers = prior.receivers(target, ops, fields)
    old = json.loads((PRIOR / "records.json").read_bytes())
    current = dict(compiler_files=files, calls=calls, excerpts=excerpts,
                   dispatch=dispatch, receivers=receivers,
                   fdes={k: v for k, v in roots.items() if k != "0x61cf670"})
    for key, value in current.items():
        require(old[key] == json.loads(json.dumps(value)), "prior " + key)
    require(len(roots) == 38 and old["target_sha256"] == TARGET, "prior count")
    require(dispatch["names"]["3"] == ["0x43f86b", "BZip2"], "tag name")
    jumps = []
    for table, expected in [(0x97ba60, 0x616c4c3), (0x97bb64, 0x616c9c3)]:
        offset = table + 12
        data = at(target, ".rodata", offset, 4)
        def match(raw):
            return table + struct.unpack("<i", raw)[0] == expected
        require(dispatch["tables"][hex(table)][3] == hex(expected)
                and match(data) and not match(prior.flip(data, 0)), "tag-3 switch")
        require(all(not match(at(target, ".rodata", k, 4)) for k in (offset-4, offset+4)),
                "adjacent tag alias")
        jumps.append([hex(table), hex(offset), data.hex(), hex(expected)])
    return roots, ops, fields, dict(inputs=files, reconstructed=len(current["fdes"]),
                                   identity=digest((PRIOR / "records.json").read_bytes()),
                                   variables=receivers, tag3=jumps)


def linked(target, ops):
    record = json.loads((LINK / "linked-comparison.json").read_bytes())
    require(record["target_sha256"] == TARGET, "C build identity")
    blobs = {}
    for name, s in record["sections"].items():
        blob = (LINK / ("linked-" + name[1:] + ".bin")).read_bytes()
        require(len(blob) == s["bytes"] and digest(blob) == s["sha256"], name)
        blobs[name] = blob
        if name != ".code":
            section = ".data" if name == ".data" else ".rodata"
            require(at(target, section, s["va"], len(blob)) == blob, "table linkage")
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    found = {}
    for row in record["records"]:
        address = record["sections"][".code"]["va"] + row["offset"]
        if address not in C_FUNCTIONS:
            continue
        frame = target.fdes[address]
        n = row["length"]
        body = blobs[".code"][row["offset"]:row["offset"]+n]
        require(address+n == frame["end"] and digest(body) == row["sha256"] and
                target.body(address, n) == body and C_FUNCTIONS[address] == row["symbol"],
                "C FDE " + hex(address))
        pos = address
        for pc, size, op, args in dis.disasm_lite(body, address):
            require(pc == pos and pc not in ops, "C boundary")
            ops[pc] = (address, body[pc-address:pc-address+size], (op+" "+args).strip())
            pos += size
        require(pos == frame["end"], "incomplete C disassembly")
        found[hex(address)] = dict(row, fde=hex(frame["fde"]), end=hex(pos))
    require(len(found) == len(C_FUNCTIONS), "linked bodies")
    return found, record["sections"]


def relative(ops, pc):
    _, raw, text = ops[pc]
    require("rip " in text, "RIP-relative required")
    return pc+len(raw) + struct.unpack("<i", raw[-4:])[0]


def references(target, ops, fields, roots):
    calls = {}
    for pc, va in DIRECT.items():
        owner, raw, dis = ops[pc]
        def reaches(b):
            return len(b) == 5 and b[0] == 0xe8 and pc + 5 + struct.unpack("<i", b[1:])[0] == va
        require(reaches(raw) and not reaches(prior.flip(raw, 1)), dis)
        if owner == WRAPPER:
            name = C_FUNCTIONS.get(va) or ("memcpy" if va == 0x63f0a60 else roots[hex(va)]["name"])
            if va == 0x61cf670:
                name = name.replace("StatusC2", "StatusC1")
            require(fields[pc] == (owner, name, va), hex(pc))
        else:
            name = C_FUNCTIONS[va]
        calls[hex(pc)] = [hex(owner), name, dis]
    for pc in (0x616cc02, 0x616cf05):
        require(relative(ops, pc) == 0x4592c8 and
                at(target, ".rodata", 0x4592c8, 8) == struct.pack("<d", 1.2), "growth constant")
    msg = b"Corrupted compressed block contents\0"
    require(relative(ops, 0x616c38d) == 0x95ab50 and
            at(target, ".rodata", 0x95ab50, len(msg)) == msg, "corruption diagnostic")
    for pc in (0x631cbce, 0x630d53d, 0x630d5b5):
        require(relative(ops, pc) == 0x64ff2a0, "randomization table")
    require(relative(ops, 0x630d486) == 0x64feea0, "CRC polynomial table")
    return calls


# These are operand and instruction checks on the matched FDEs, not a
# declaration that any particular runtime input follows a given path.
CHECKS = {
    0x616c01e: "mov r13, rsi",
    0x616c035: "mov qword ptr [rbp - 0x100], rdx",
    0x616c03c: "mov qword ptr [rbp - 0xf0], rcx",
    0x616c055: "mov dword ptr [rbp - 0xf8], r9d",
    0x616c09d: "cmp dword ptr [rbp - 0xf8], 1",
    0x616c0a4: "movzx eax, byte ptr [r13 + 0x10]",
    0x616c0a9: "ja 0x616c0d0",
    0x616c4cf: "lea rax, [rax + rax*4]",
    0x616c4d3: "and rax, 0xfffffffffffff000",
    0x616c4d9: "add rax, 0x1000",
    0x616c4e2: "cmova rax, rdx",
    0x616c4f7: "xor edx, edx", 0x616c4f9: "xor esi, esi",
    0x616c52f: "jne 0x616c41f",
    0x616c558: "je 0x616cdd1", 0x616c592: "je 0x616cbf0",
    0x616c598: "cmp eax, 4", 0x616c59b: "je 0x616cb18",
    0x616c5ce: "jmp 0x616c41f",
    0x616c9ec: "jns 0x616cd5b", 0x616ca19: "je 0x616cad3",
    0x616ca33: "sub qword ptr [rbp - 0xf0], rdx", 0x616ca3a: "jmp 0x616c4ec",
    0x616cd65: "mov qword ptr [rbp - 0x100], rdx",
    0x616cd71: "jmp 0x616ca33", 0x616cae6: "jmp 0x616c42b",
    0x61bd513: "cmp ecx, 0x1c", 0x61bd516: "ja 0x61bd538",
    0x61bd529: "shl edi, cl", 0x61bd52e: "mov dword ptr [rdx], edi",
    0x616ce01: "je 0x616cef6", 0x616ce07: "cmp eax, 4",
    0x616ce0a: "je 0x616cb18", 0x616ce1c: "jmp 0x616ccfc",
    0x616cc1a: "cvttsd2si rsi, xmm0", 0x616cc81: "sub esi, edx",
    0x616cc90: "jmp 0x616c584", 0x616cf1a: "cvttsd2si rax, xmm0",
    0x616cf79: "sub esi, edx", 0x616cf88: "jmp 0x616cdf3",
    0x616cb25: "sub ecx, dword ptr [rbp - 0xb0]",
    0x616cb2b: "mov qword ptr [rbp - 0xf0], rcx",
    0x616cb37: "jmp 0x616c1d4", 0x616c1f7: "mov qword ptr [rbx + 8], rcx",
    0x616cd08: "jmp 0x616c41f",
    0x616c42b: "cmp al, 7", 0x616c42d: "jne 0x616cf99",
    0x616cf99: "ja 0x616cfa8", 0x616cf9b: "cmp al, 6",
    0x616cf9d: "jne 0x616c33b", 0x616c368: "mov esi, 2",
    0x616c37b: "mov qword ptr [rbp - 0xd8], 0x23", 0x61cf695: "mov byte ptr [rdi], sil",
    0x630d090: "mov ebp, edx", 0x630d110: "mov byte ptr [rax + 0x2c], bpl",
    0x631b053: "shr esi, cl", 0x631b055: "and esi, 1",
    0x631b058: "mov byte ptr [rbx + 0x14], sil",
    0x631cb91: "cmp byte ptr [rbx + 0x14], 0", 0x631cb98: "je 0x631cd4b",
    0x631cbb1: "mov dword ptr [rbx + 0x1c], 1",
    0x631cbd7: "sub ecx, 1", 0x631cbe8: "xor ecx, esi",
    0x630d239: "cmp byte ptr [rbx + 0x2c], 0",
    0x630d23d: "movzx edx, byte ptr [rbx + 0x14]",
    0x630d245: "je 0x630d450", 0x630d450: "test dl, dl", 0x630d452: "je 0x630d7c8",
    0x630d54b: "cmp ecx, 0x1ff", 0x630d561: "sub eax, 1",
    0x630d567: "cmp eax, 1", 0x630d56d: "sete cl", 0x630d576: "xor ecx, r12d",
    0x630d3d3: "not eax", 0x630d3db: "cmp eax, dword ptr [rbx + 0xc68]",
    0x630d3e1: "jne 0x630e11b", 0x630d3f4: "rol edx, 1", 0x630d3f6: "xor eax, edx",
    0x630d406: "cmp eax, 4", 0x630d409: "je 0x630e109",
    0x630e10f: "cmp dword ptr [rbx + 0xc74], edi",
    0x630e115: "je 0x630d419", 0x630e11f: "mov eax, 0xfffffffc",
}

RANGES = [
    (0x616c4c3, 0x616c5d3), (0x616c9c3, 0x616ca3f), (0x616cad3, 0x616caeb),
    (0x616cb18, 0x616cb3c), (0x616cbf0, 0x616cc95), (0x616cd5b, 0x616cd76),
    (0x616cdd1, 0x616ce21), (0x616cef6, 0x616cf8d), (0x616c41f, 0x616c433),
    (0x616cf99, 0x616cfa8), (0x616c33b, 0x616c3a0), (0x61cf68c, 0x61cf698),
    (0x631b043, 0x631b061), (0x631cb91, 0x631cbf2), (0x630d239, 0x630d24b),
    (0x630d450, 0x630d461), (0x630d529, 0x630d579), (0x630d3cd, 0x630d419),
    (0x630e109, 0x630e12f),
]


def instructions(ops):
    for pc, expected in CHECKS.items():
        require(ops[pc][2] == expected, f"{pc:#x} expected {expected}")
    excerpts = {}
    for lo, hi in RANGES:
        lines = []
        p = lo
        while p < hi:
            _, raw, dis = ops[p]
            lines.append([hex(p), dis])
            p += len(raw)
        require(p == hi, "range")
        excerpts[hex(lo)] = lines
    return excerpts


def protocol(target, source):
    upstream = (VENDOR / "randtable.c").read_bytes()
    require(digest(upstream) == "407054ca6f54cd737dbc26ceb6b7874b55a0fcff86c2eb23cbec2fbdbb884815",
            "wrong protocol revision")
    numbers = [int(x) for x in re.findall(rb"\d+", upstream.split(b"{", 1)[1].split(b"}", 1)[0])]
    rust = source.read_text()
    rendered = rust.split("const RANDOM_OFFSETS: [u16; 512] = [", 1)[1].split("];", 1)[0]
    require(numbers == list(map(int, re.findall(r"\d+", rendered))) and min(numbers) > 0,
            "Rust randomization sequence")
    for line in (VENDOR / "LICENSE").read_text().strip().splitlines():
        if line.strip():
            require("// " + line.rstrip() + "\n" in rust, "protocol attribution")
    random_table = at(target, ".data", 0x64ff2a0, 2048)
    require(struct.pack("<512I", *numbers) == random_table, "node randomization table")
    crc = []
    for n in range(256):
        v = n << 24
        for _ in range(8):
            v = ((v << 1) & 0xffffffff) ^ (0x04c11db7 if v >> 31 else 0)
        crc.append(v)
    table = at(target, ".data", 0x64feea0, 1024)
    require(table == struct.pack("<256I", *crc), "CRC constants")
    for live, proposed in [(table, struct.pack("<256I", *crc)),
                           (random_table, struct.pack("<512I", *numbers))]:
        for i in range(0, len(proposed), 4):
            require(prior.flip(proposed, i) != live, "table mutation")
    return dict(crc=digest(table), randomized=digest(random_table), vendor=digest(upstream),
                rust=digest(source.read_bytes()), checked_words=768)


def fixtures(source):
    native_log = (HERE / "native.log").read_text()
    vectors_log = (HERE / "vectors.log").read_text()
    first = (HERE / "first.log").read_text()
    require("AssertionError: ('accepted mutation'" in first and "invalid" in first,
            "missing negative run")
    for path, log in [(HERE / "harness.rs", vectors_log), (HERE / "vectors.py", vectors_log),
                      (HERE / "reference.cc", native_log), (source, vectors_log),
                      (PRIOR / "reference.cc", native_log)]:
        require(digest(path.read_bytes()) + "  " in log, "log " + path.name)
    h = digest((HERE / "expected.txt").read_bytes())
    require(native_log.count(h + "  ") == 2 and h + "  " in vectors_log, "fixture pin")
    require("2 passed; 0 failed" in vectors_log and "PASS exact requests 1425" in vectors_log,
            "Linux driver results")
    require("accepted mutation 20\nbit error 412" in vectors_log and
            "truncations 54" in vectors_log and "513 flips, table wraps" in vectors_log
            and "structured rejection 11" in vectors_log and "randomized second block 1" in vectors_log,
            "differential controls")
    for x in ["bzlib.c", "compress.c", "decompress.c", "blocksort.c", "randtable.c",
              "crctable.c", "huffman.c", "bzlib_private.h", "bzlib.h"]:
        require(digest((VENDOR / x).read_bytes()) + "  " + x in native_log, x)
    summary = []
    for i, line in enumerate((HERE / "expected.txt").read_text().splitlines()):
        word, version, tag, frame, footer, raw = line.split()
        frame, footer, plain = map(bytes.fromhex, (frame, footer, raw))
        require((word, int(version), int(tag), frame[-5]) == ("sst", i, 3, 3), "fixture tag")
        magic = 0x88e241b785f4cff7 if i else 0xdb4775248b80fb57
        require(len(footer) == (53 if i else 48) and
                int.from_bytes(footer[-8:], "little") == magic and
                (not i or int.from_bytes(footer[-12:-8], "little") == i), "fixture footer")
        pay = frame[:-5]
        used = 0
        if i >= 2:
            n = 0
            for j, b in enumerate(pay[:5]):
                n |= (b & 127) << (7 * j)
                if b < 128:
                    used = j + 1
                    break
            require(used > 0 and n == len(plain), "fixture prefix")
        dec = bz2.BZ2Decompressor()
        require(dec.decompress(pay[used:] + b"tail", max_length=len(plain)+1) == plain
                and dec.eof and dec.unused_data == b"tail", "fixture contents")
        summary.append(dict(version=i, payload=len(pay), prefix=pay[:used].hex(),
                            checksum=frame[-4:].hex(), raw=len(plain), sha256=digest(plain)))
    require(len(summary) == 6, "format range")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--proposal", type=Path, default=Path.cwd())
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    source = args.proposal / SOURCE
    target = prior.unwind.load_target()
    require(TARGET == prior.TARGET == prior.unwind.SHA256, "node identity")
    roots, ops, fields, route = reads(target)
    found, sections = linked(target, ops)
    calls = references(target, ops, fields, roots)
    excerpts = instructions(ops)
    protocol_data = protocol(target, source)
    fixtures_data = fixtures(source)
    result = dict(target_sha256=TARGET, upstream=route, c_fdes=found, c_build=sections,
                  status=roots["0x61cf670"], calls=calls, excerpts=excerpts,
                  checks={hex(k): op for k, op in CHECKS.items()},
                  constants=protocol_data, ssts=fixtures_data)
    raw = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    path = HERE / "records.json"
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, "records differ")
    print("Linux x86-64 node #115", TARGET)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__, "static")
    print("Matched prior route", route["reconstructed"], "FDEs + Status",
          roots["0x61cf670"]["size"], "bytes")
    print("Matched", len(found), "BZip2 FDEs", sum(row["length"] for row in found.values()), "bytes")
    print("Tag 3", route["tag3"])
    print("14 near calls, 83 instruction checks, 2 growth constants, status code and diagnostic")
    print("512 randomization and 256 CRC values with per-word bit controls")
    print("Rejected 2 shifted tag targets, 4 neighboring tag destinations and 14 changed displacements")
    print("Rechecked all", len(fixtures_data), "SST payloads, footers, tags, sizes and first-stream tails")
    print("PASS records.json", digest(raw))


if __name__ == "__main__":
    main()
