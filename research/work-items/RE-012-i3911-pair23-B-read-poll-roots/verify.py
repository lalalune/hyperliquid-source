"""RE-012 #3911. Inspect #115 as ELF data only. Run in the repository root."""
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path.cwd() / "tools"))
import foundation_lsda_call_site as lsda

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RPC, LISTENER, INLINE = 0x5ab4390, 0x2b788e0, 0x2cad9b0
EXACT, HEADER, TIMED = 0x5ab3a50, 0x2b780d0, 0x2b698f0
CENSUS = {RPC, LISTENER, EXACT, HEADER, TIMED}
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def check(ok, message):
    if not ok:
        raise ValueError(message)


def rip(ins):
    operands = [op for op in ins.operands if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP]
    check(len(operands) == 1, hex(ins.address))
    return ins.address + ins.size + operands[0].mem.disp


def fde(eh, base, row):
    """The index locates the record. Re-decode its CIE, FDE and exception-table pointer."""
    p = int(row[4], 16) - base
    length, back = struct.unpack_from("<II", eh, p)
    q = p + 4 - back
    clength, tag = struct.unpack_from("<II", eh, q)
    check(tag == 0 and q + base == int(row[5], 16), "CIE pointer")
    cie = lsda.parse_cie(eh, q + 8, base, q + 4 + clength)
    obj, _ = lsda.parse_fde(eh, p + 8, cie, base, p + 4 + length)
    check([obj["entry"], obj["end"], obj["range"]] == [int(x, 0) for x in row[:3]], "FDE range")
    check(obj["lsda"]["value"] == int(row[6], 16) and not obj["lsda"]["indirect"], "LSDA pointer")
    return dict(start=row[0], end=row[1], length=obj["range"], fde=row[4], cie=row[5], lsda=row[6])


def census(m, text):
    """Look only for rel32 E8/E9 to the five selected readers and helpers."""
    off, va, size = (text[k] for k in ("sh_offset", "sh_addr", "sh_size"))
    hits = {}
    for match in re.finditer(b"[\xe8\xe9]", memoryview(m)[off:off + size - 4]):
        i = match.start()
        dest = va + i + 5 + struct.unpack_from("<i", m, off + i + 1)[0]
        if dest in CENSUS:
            hits[va + i] = dest
    return hits


def inspect(m):
    check(hashlib.sha256(m).hexdigest() == SHA, "wrong target")
    elf = ELFFile(m)
    text, eh, gx, ro, rel = [elf.get_section_by_name(s) for s in
                             (".text", ".eh_frame", ".gcc_except_table", ".rodata", ".rela.dyn")]
    td = text["sh_offset"] - text["sh_addr"]
    rd = ro["sh_offset"] - ro["sh_addr"]
    check(td == -4096 and rd == 0, "section mapping changed")
    hits = census(m, text)
    slots = {0x64e7790: 0x477f8c0, 0x64e7798: 0x47855c0, 0x64e0b18: 0x150b310,
             0x64df598: 0x6355900, 0x64df4a0: 0x635de30, 0x64e1358: 0x5ce94c0}
    found = [(at, typ, dest) for at, typ, dest in struct.iter_unpack("<QQq", rel.data()) if at in slots]
    check(sorted(found) == sorted((k, 8, v) for k, v in slots.items()), "R_X86_64_RELATIVE")
    ehdata, gxdata = eh.data(), gx.data()
    records, insns, edges, tables = {}, {}, [], {}
    pending = sorted(hits, reverse=True)
    with Path("work/index/node-115-fde.tsv").open() as source:
        next(source)
        for line in source:
            row = line.rstrip().split("\t")
            a, b = int(row[0], 16), int(row[1], 16)
            local = []
            while pending and pending[-1] < b:
                site = pending.pop()
                check(a <= site, "unowned rel32")
                local.append(site)
            if a not in CENSUS | {INLINE, 0x26ff830} and not local:
                continue
            rec = records[hex(a)] = fde(ehdata, eh["sh_addr"], row)
            blob = m[a + td:b + td]
            rec["sha256"] = hashlib.sha256(blob).hexdigest()
            decoded = {addr: (size, op, args) for addr, size, op, args in cs.disasm_lite(blob, a)}
            check(sum(v[0] for v in decoded.values()) == len(blob), "partial disassembly")
            rec["instructions"] = len(decoded)
            rows = lsda.decode_lsda(gxdata, int(row[6], 16), gx["sh_addr"])["call_sites"]
            rec["lsda_rows"] = len(rows)
            if a in (RPC, LISTENER, INLINE):
                insns[a] = decoded
            for site in local:
                size, op, args = decoded[site]
                check((size, op, args) == (5, "call", hex(hits[site])), "not an instruction-aligned call")
                covers = [r for r in rows if r["start_offset"] <= site - a
                          and site - a + size <= r["start_offset"] + r["byte_length"]]
                check(len(covers) == 1, "missing LSDA row")
                r = covers[0]
                offset = int(r["landing_pad"], 16)
                landing = a + offset if offset else None
                check(landing is None or landing in decoded, "landing pad boundary")
                edges.append(dict(caller=hex(a), site=hex(site), target=args,
                                  bytes=m[site + td:site + td + size].hex(),
                                  interval=[hex(a + r["start_offset"]),
                                            hex(a + r["start_offset"] + r["byte_length"])],
                                  landing_pad=hex(landing) if landing else None, action=r["action"]))
    check(not pending and len(hits) == len(edges) == 21, "call census changed")
    for dest, n, owners in ((RPC, 7, 6), (LISTENER, 6, 6), (EXACT, 3, 1), (HEADER, 3, 2), (TIMED, 2, 2)):
        seq = [e for e in edges if e["target"] == hex(dest)]
        check(len(seq) == n and len({e["caller"] for e in seq}) == owners, "unexpected direct callers")
    for owner, targets in ((RPC, [EXACT] * 3), (LISTENER, [HEADER, HEADER, TIMED]), (INLINE, [TIMED, HEADER])):
        check([e["target"] for e in edges if e["caller"] == hex(owner)] == list(map(hex, targets)), "sharing")

    def ins(at, owner=INLINE):
        count = insns[owner][at][0]
        return next(cs.disasm(m[at + td:at + td + count], at))

    for owner, site, va, n in ((RPC, 0x5ab43c4, 0x93a02c, 6), (LISTENER, 0x2b78914, 0x604c44, 6),
                               (INLINE, 0x2cae1a6, 0x60ba38, 6), (INLINE, 0x2cae7c8, 0x60ba50, 4),
                               (INLINE, 0x2cae788, 0x60ba70, 4), (INLINE, 0x2cae810, 0x60ba90, 4)):
        check(rip(ins(site, owner)) == va, "table LEA")
        entries = [va + d for d in struct.unpack_from("<" + n * "i", m, rd + va)]
        check(len(set(entries)) == n and all(v in insns[owner] for v in entries), "dispatch destinations")
        tables[hex(va)] = dict(owner=hex(owner), lea=hex(site), entries=list(map(hex, entries)))
    check(tables["0x60ba38"]["entries"][3:] == ["0x2cae7f7", "0x2cae777", "0x2cae7aa"], "suspensions")

    # The compressed and plain results converge on the same typed decoder.
    for at, slot in ((0x2caff94, 0x64e7790), (0x2cb0078, 0x64e7798), (0x2cb0f15, 0x64e0b18),
                     (0x2cb0ccc, 0x64df598), (0x2cb00a5, 0x64df4a0), (0x2cb0986, 0x64e1358),
                     (0x2cafd3f, 0x64df4a0)):
        check(ins(at).mnemonic == "call" and rip(ins(at)) == slot, "wrong service")
    check(ins(0x2cb015e).op_str == "0x26ff830" and ins(0x2cb015e).mnemonic == "call", "typed decoder")
    strings = {}
    for at, expected in ((0x2cb0545, b"EvmKvsMsg"), (0x2cb0647, b"tcp_bytes"), (0x2cb0d75, b"tcp_read_exact")):
        address = rip(ins(at))
        check(m[rd + address:rd + address + len(expected)] == expected, "label")
        strings[hex(at)] = [hex(address), expected.decode()]
    for at, seconds in ((0x2cb069e, 40.0), (0x2cb0dd9, 20.0)):
        check(struct.unpack_from("<d", m, rd + rip(ins(at)))[0] == seconds, "timer")
    spans = [(0x2cad9c1, 0x2cad9f0), (0x2cae188, 0x2cae1e9), (0x2cae777, 0x2cae82d),
             (0x2cafbf6, 0x2cafc1b), (0x2cafd25, 0x2cafd87), (0x2cafee2, 0x2cafef7),
             (0x2caff1d, 0x2caff9a), (0x2cb0069, 0x2cb00dc), (0x2cb012a, 0x2cb0163),
             (0x2cb0530, 0x2cb06ab), (0x2cb0949, 0x2cb0994), (0x2cb0c7f, 0x2cb0deb),
             (0x2cb0efa, 0x2cb0f1b), (0x2cb0f6b, 0x2cb0f85), (0x2cb171f, 0x2cb1750)]
    snippets = []
    for start, end in spans:
        check(start in insns[INLINE] and end in insns[INLINE], "incomplete span")
        snippets.extend([hex(x), m[x + td:x + td + size].hex(), op, arg]
                        for x, (size, op, arg) in insns[INLINE].items() if start <= x < end)
    checks = boundaries(ins)
    return dict(node115_sha256=SHA, bodies=records, direct_rel32=edges, tables=tables,
                relative_slots={hex(k): hex(v) for k, v in slots.items()}, labels=strings,
                selected_instructions=snippets, projection=checks)


def boundaries(ins):
    """Evaluate only the unsigned length/marker/first-chunk predicates after a ready header."""
    points = [0x2cb0595, 0x2cb0597, 0x2cb0ca4, 0x2cb0caa, 0x2cb0d20, 0x2cb0d26, 0x2cafd7a]
    raw = {addr: bytes(ins(addr).bytes) for addr in points}
    for at, text in ((0x2cb05a3, "qword ptr [r12 + 0x480], rdx"), (0x2cb05f0, "qword ptr [r12 + 0x4a8], rdx"),
                     (0x2cb0617, "qword ptr [r12 + 0x4b0], rdx"), (0x2cb0c9d, "qword ptr [rcx + 0x4b0], r15"),
                     (0x2cb0cae, "byte ptr [rcx + 0x4d8]")):
        check(ins(at).op_str == text, hex(at))
    check(ins(0x2cb0cae).mnemonic == "sete" and ins(0x2cb0d2b).mnemonic == "cmovb"
          and ins(0x2cafd81).mnemonic == "jb" and ins(0x2cb0cc2).mnemonic == "je", "predicates")

    def evaluate(data):
        seen = {at: next(cs.disasm(blob, at)) for at, blob in data.items()}

        def immediate(at):
            operand = seen[at].operands[-1]
            check(operand.type == X86_OP_IMM, "immediate")
            return operand.imm

        result = []
        for length in (0, 1, 3999999, 4000000, 4000001, 0xffffffff):
            for marker in (0, 1, 2, 255):
                cmp = seen[0x2cb0ca4].mnemonic
                check(cmp in ("jb", "jbe"), "limit guard")
                rejected = immediate(0x2cb0597) < length or (cmp == "jbe" and immediate(0x2cb0597) == length)
                first = 0 if rejected else (length if length < immediate(0x2cb0d20) else immediate(0x2cb0d26))
                result.append([length, marker, immediate(0x2cb0595), rejected, first,
                               first > 0 and first >= immediate(0x2cafd7a),
                               not rejected and marker == immediate(0x2cb0caa)])
        return result

    expected = [[n, flag, 1, n > 4000000, n if n <= 4000000 else 0, n == 4000000,
                 n <= 4000000 and flag == 1] for n in (0, 1, 3999999, 4000000, 4000001, 0xffffffff)
                for flag in (0, 1, 2, 255)]
    check(evaluate(raw) == expected, "boundary projection")
    controls = {}
    for at, index in ((0x2cb0595, -1), (0x2cb0597, -4), (0x2cb0ca4, 1), (0x2cb0caa, -1),
                      (0x2cb0d26, -4), (0x2cafd7a, -4)):
        blob = bytearray(raw[at])
        blob[index] ^= 4 if at == 0x2cb0ca4 else 1
        candidate = evaluate({**raw, at: bytes(blob)})
        changes = sum(a != b for a, b in zip(candidate, expected))
        check(changes > 0, "missed mutation")
        controls[hex(at)] = dict(mutated=blob.hex(), changed_cases=changes)
    return dict(columns=["length", "marker", "header_timer_byte", "reject", "first_chunk",
                         "print_on_first_completion", "choose_lz4_after_complete_body"],
                cases=expected, controls=controls)


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as m:
        actual = inspect(m)
    content = json.dumps(actual, indent=2, sort_keys=True) + "\n"
    if sys.argv[1:] == ["--record"]:
        (HERE / "observed.json").write_text(content)
    check((HERE / "observed.json").read_text() == content, "static observations differ")
    print("RE-012 #3911", SHA, "21 rel32 calls, 6 dispatch tables, 24 boundary projections, 6 mutations rejected")
