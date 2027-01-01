"""Static #115 checks plus link checks on the separately compiled fixture executables."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

HERE = Path(__file__).resolve().parent
W = Path(sys.argv[1])
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
TRACK, SUB, ADD, DEBIT = 0x3c003c0, 0x6487478, 0x6487460, 0x6476690
EVENT, PAYOUT, PANIC = 0x64e4ea8, 0x64e4eb0, 0x64df830
SLOTS = {EVENT: 0x4524e40, PAYOUT: 0x3d4e900, PANIC: 0x1680c10}
LOCATIONS = {
    SUB: ("l1/src/qtys/impl_wei.rs", 6, 1),
    ADD: ("l1/src/qtys/mod.rs", 835, 1),
    DEBIT: ("l1/src/spot_clearinghouse/types.rs", 159, 50),
    0x64768d8: ("l1/src/spot_meta.rs", 119, 33),
}
# Ordered by call role. A symbol of the expected category and the same address
# on every repeated edge are both required.
PLAIN = [0x4ef4a80, 0x582c1a0, 0x4dc9f80, 0x4da7b80]
KEYED = [0x2b6e540, 0x26f8030, 0x26f7480, 0x2dbba80, 0x2423ae0]
POOLS = [[0x4dc0cd0, 0x4da6840], [0x2dbaf90, 0x24247b0]]
ROLES = {
    0x4ef4a80: "IndexMap$LT$K$C$V$C$S$GT$5entry",
    0x2b6e540: "IndexMap$LT$K$C$V$C$S$GT$4hash",
    0x26f8030: "IndexMapCore$LT$K$C$V$GT$$GT$5entry",
    TRACK: "5debit5track17h", EVENT: "14overflow_event14overflow_event",
    PAYOUT: "recipient", PANIC: "6option13unwrap_failed",
}
for lookup, pool in zip((PLAIN, KEYED), POOLS):
    ROLES[lookup[-3]] = "indexmap3map4core5entry18Entry$LT$K$C$V$GT$10or_default"
    for entry, default in (lookup[-2:], pool):
        ROLES[entry] = "5debit3map18L1Map$LT$K$C$V$GT$5entry"
        ROLES[default] = "5debit3map18Entry$LT$K$C$V$GT$10or_default"


def schedule(keyed):
    lookup = KEYED if keyed else PLAIN
    sub, add = [SUB, EVENT], [ADD, EVENT]
    credit = lookup + [TRACK]
    return (lookup + sub + credit + sub + [PAYOUT] + credit + sub +
            POOLS[keyed] + sub + add + [DEBIT, PANIC] + 3 * add)


def links(section):
    return {a: b for a, kind, b in struct.iter_unpack("<QQq", section) if kind == 8}


def image_bytes(blob, sections, va, n):
    for s in sections:
        if s["type"] != 8 and s["addr"] <= va and va+n <= s["addr"]+s["size"] and s["flags"] & 2:
            pos = s["offset"] + va - s["addr"]
            return blob[pos:pos+n]
    raise ValueError(f"not allocated or file-backed at {va:#x}")


class Build:
    def __init__(self, mode):
        p = W/"a"/mode/"debit"
        o = p.with_suffix(".o")
        self.obj = o
        self.blob = p.read_bytes()
        for f in (o, p):
            need(f.read_bytes() == (W/"b"/mode/f.name).read_bytes(), f"two-build {f.name}")
        self.functions = elf.functions(o.read_bytes())
        self.sections = elf.sections(self.blob)
        e = ELFFile(io.BytesIO(self.blob))
        self.rel = links(e.get_section_by_name(".rela.dyn").data())
        self.symbols = {s.name: (s["st_value"], s["st_size"])
                        for s in e.get_section_by_name(".symtab").iter_symbols()
                        if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}

    def read(self, va, n):
        return image_bytes(self.blob, self.sections, va, n)

    def body(self, sym):
        return self.read(*self.symbols[sym])


def location(read, reloc, address):
    n, line, col = struct.unpack("<QII", read(address+8, 16))
    need(0 < n <= 256, "location length")
    return read(reloc[address], n).decode(), line, col


def relative(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def check_linked(b, sym, src, fields):
    va, size = b.symbols[sym]
    linked = b.body(sym)
    need(len(src) == size, sym + " linked size")
    placed = bytearray(src)
    resolved = []
    for r in fields:
        off = r["offset"]
        dest = relative(linked, va, off)
        if r["kind"] in (4, 9):
            name = r["symbol"].removeprefix(".text.")
            callee = dest if r["kind"] == 4 else b.rel[dest]
            need(callee == b.symbols[name][0], "linked " + name)
        else:
            need(r["kind"] == 2, "linked PC32")
        struct.pack_into("<i", placed, off, dest-va-off-4)
        resolved.append(dest)
    need(placed == linked, "independent executable outside relocation fields")
    return resolved


def place(src, fields, va, destinations):
    out = bytearray(src)
    for r, dest in zip(fields, destinations, strict=True):
        off = r["offset"]
        need(r["width"] == 4 and r["kind"] in (2, 4, 9) and r["addend"] == -4
             and src[off:off+4] == bytes(4), "object field")
        struct.pack_into("<i", out, off, dest-va-off-4)
    return bytes(out)


def decode(raw, va):
    ins = list(MD.disasm(raw, va))
    need(sum(i.size for i in ins) == len(raw), "decode")
    pcs = {i.address for i in ins}
    jumps = [(i.address-va, i.operands[0].imm-va) for i in ins if i.group(cs.CS_GRP_JUMP)]
    need(all(va+j in pcs for _, j in jumps), "branch boundary")
    return ins, jumps


def controls(t, va, src, raw, fields, expected):
    masked = {i for r in fields for i in range(r["offset"], r["offset"]+4)}
    need(len(masked) == len(fields)*4, "mask overlap")
    placed = place(src, fields, va, expected)
    need(placed == raw, "role placement")
    stripped = elf.strip(fields)
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        cmp = elf.bp.compare(src, bytes(bad), stripped)
        need(cmp["relocation_qualified"] == (i in masked) and bad != placed, "mask control")
    for j in range(len(fields)):
        wrong = expected.copy()
        wrong[j] += 1
        need(place(src, fields, va, wrong) != raw, "redirected operand")
    for delta in (-1, 1):
        need(t.read(va+delta, len(raw)) != placed, "boundary shift")
    print("rejected one-bit changes", len(raw), "including", len(masked),
          "masked bytes by placement, redirected fields", len(fields), "shifts 2")


def helpers():
    # Read the actual linked Rust inputs instead of comparing only the call symbol.
    event = W/"libnode115_overflow_event.rlib"
    meta = W/"a/libmetadata.rlib"
    need(meta.read_bytes() == (W/"b/libmetadata.rlib").read_bytes(), "metadata rebuild")
    found = {}
    sysroot = Path(subprocess.check_output(
        ["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    core, = sysroot.glob("libcore-*.rlib")
    print("libcore", core.name, elf.sha(core.read_bytes()))
    for lib in (meta, event, core):
        for name in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
            if name.endswith(".o"):
                obj = subprocess.check_output(["ar", "p", lib, name])
                for sym, result in elf.functions(obj).items():
                    if (sym == "recipient" or "8metadata5track17h" in sym or ROLES[EVENT] in sym
                            or (lib == meta and "16binary_search_by17h" in sym)
                            or (lib == core and sym.endswith((ROLES[PANIC], "9panicking5panic")))):
                        need(sym not in found, "duplicate helper")
                        found[sym] = result
    need("recipient" in found, "metadata")
    return found


def exact_leaf(t, b, functions, parent, field, name, va):
    symbol = field["symbol"].removeprefix(".text.")
    code, relas = functions[symbol]
    need(field["kind"] == 4 and not relas and name in symbol, "direct leaf")
    where = relative(b.body(parent), b.symbols[parent][0], field["offset"])
    need(b.symbols[symbol][0] == where, "linked leaf")
    need(code == b.body(symbol) == t.read(va, t.fde_extent(va)), "raw leaf")
    print(hex(va), symbol, "raw including linkage", len(code), elf.sha(code))
    return dict(start=va, symbol=symbol, raw_equal_bytes=len(code), sha256=elf.sha(code))


def helper_report(t, b, external, sym, dest, role):
    original = sym
    if dest == TRACK:
        thunk, links = b.functions[sym]
        need(len(thunk) == 6 and thunk[:2] == b"\xff\x25" and len(links) == 1,
             "jump-only tracker adapter")
        check_linked(b, sym, thunk, links)
        sym = links[0]["symbol"]
        need("8metadata5track17h" in sym, "tracker implementation")
    bound = SLOTS.get(dest, dest)
    target_size = t.fde_extent(bound)
    target = t.read(bound, target_size)
    record = dict(role=role, destination=hex(bound), target_length=target_size,
                  target_sha256=elf.sha(target), source_symbol=sym, linked_length=len(b.body(sym)))
    if original != sym:
        record["via_jump"] = original
    pair = b.functions.get(sym) or external.get(sym)
    need(pair is not None, "missing direct helper " + sym)
    body, fields = pair
    need(len(body) == len(b.body(sym)), "linked helper size")
    record.update(source_sha256=elf.sha(body), field_count=len(fields))
    if len(body) != target_size:
        record["comparison"] = "extent mismatch"
    else:
        cmp = elf.bp.compare(body, target, elf.strip(fields))
        need(cmp["relocation_qualified"], "helper " + sym)
        live = elf.bp.compare(body, b.body(sym), elf.strip(fields))
        need(live["relocation_qualified"] or live["raw_equal"], "linked helper content")
        record.update(comparison="relocation-qualified", raw_equal=cmp["raw_equal_bytes"],
                      target_references=[r["resolved"] for r in elf.resolve(fields, target, bound)])
        if dest == PANIC:
            message = b"called `Option::unwrap()` on a `None` value"
            refs = check_linked(b, sym, body, fields)
            need(place(body, fields, bound, [0x46e992, 0x64df730]) == target, "unwrap placement")
            need(b.read(refs[0], len(message)) == elf.rodata(t, 0x46e992, len(message))
                 == message, "panic message")
            panic = fields[1]["symbol"]
            inner, calls = external[panic]
            direct = t.read(0x1680e60, t.fde_extent(0x1680e60))
            check_linked(b, panic, inner, calls)
            need(place(inner, calls, 0x1680e60, [0x64df6b8]) == direct
                 and "9panicking9panic_fmt" in calls[0]["symbol"], "panic format edge")
            print("panic", hex(0x1680e60), direct.hex(), message.decode())
        if dest == KEYED[0]:
            need(place(body, fields, bound, [0x2b41610]) == target, "writer placement")
            record["writer"] = exact_leaf(t, b, b.functions, sym, fields[0],
                                          "5write17h", 0x2b41610)
        if dest == PAYOUT:
            record["search"] = exact_leaf(t, b, external, sym, fields[0],
                                          "16binary_search_by17h", 0x4556d70)
            # The same helper returns to each split. Compare the linked binary64
            # constants, panic site and divide/limit operands via actual displacements.
            expected = [0x4556d70, 0x459510, 0x4590b8, 0x451210, 0x450170, 0x459010,
                        0x459090, 0x459090, 0x459360, 0x458d58, 0x451210, 0x450170,
                        0x459510, 0x4590b8, 0x64768d8, PANIC]
            need(place(body, fields, bound, expected) == target, "metadata placement")
            for r, addr in zip(fields, expected, strict=True):
                where = relative(b.body(sym), b.symbols[sym][0], r["offset"])
                if addr == 0x64768d8:
                    need(location(b.read, b.rel, where) == LOCATIONS[addr], "metadata panic")
                elif addr == PANIC:
                    need(b.rel[where] == b.symbols[r["symbol"]][0], "metadata unwrap")
                elif r["kind"] == 2:
                    size = 16 if addr in (0x451210, 0x450170) else 8
                    need(b.read(where, size) == elf.rodata(t, addr, size), "metadata literal")
            print("metadata literals, panic and complete return", body.hex())
    print(hex(bound), role, record["linked_length"], target_size, record["comparison"])
    return record


def callers(t, sites, va):
    evidence = []
    for start, pc in sites:
        length = t.fde_extent(start)
        seq = list(MD.disasm(t.read(start, length), start))
        n = next(n for n, i in enumerate(seq) if i.address == pc)
        call = seq[n]
        need(call.bytes[0] == 0xe8 and call.operands[0].imm == va, "caller edge")
        words = " ".join(i.op_str for i in seq[n-15:n])
        need(all(x in words for x in ("0x88]", "0x90]", "0x9d]", "0x60]", "r8", "r9"))
             and seq[n-1].mnemonic == "push", "caller arguments")
        buf = t.read(seq[n-15].address, pc+call.size-seq[n-15].address)
        print("caller", hex(start), hex(start+length), hex(pc), hex(seq[n-15].address), buf.hex())
        evidence.append(dict(fde_start=start, fde_end=start+length, site=pc))
    return evidence


def compare(t, node, external, keyed, offset):
    if keyed:
        mode, va, length, equal, count = "keyed", 0x22e6390, 1013, 878, 24
        packet, previous_digest, prior_size = "spot-keyed-debit", "7e0233adcb8fe84e70928ba3db928fd0db0785b849a15356fa1c630068aa5242", 1044
        sites = [(0x2c25160, 0x2c2620c)]
    else:
        mode, va, length, equal, count = "plain", 0x5aefb10, 919, 798, 28
        packet, previous_digest, prior_size = "spot-debit", "0ede4b783f0ae48193e06f5f92b52b18fb36803183d67417747af7c6936a189e", 909
        sites = [(0x555ad20, 0x555bb39), (0x555bee0, 0x555ccf9)]
    b = Build(mode)
    src, fields = b.functions["split"]
    raw = t.read(va, t.fde_extent(va))
    expected = schedule(keyed)
    report = elf.bp.compare(src, raw, elf.strip(fields))
    baseline = (HERE/"before"/(packet.removeprefix("spot-")+".bin")).read_bytes()
    need(elf.sha(baseline) == previous_digest and len(baseline) == prior_size,
         "prior unmatched body")
    # A separate reconstruction reached the same object at both call sites.
    paired = HERE.parent/("RE-007-risk-"+packet)
    need((paired/"bodies.bin").read_bytes() == src, "independent split object")
    relocated = place(src, fields, va, expected)
    need(relocated == raw, "unmasked scheduled body")
    need(len(src) == len(raw) == length and report["relocation_qualified"]
         and report["raw_equal_bytes"] == equal and not report["raw_equal"], "body")
    print(mode, hex(va), hex(va+length), "prior length", prior_size, "new", length,
          "raw", equal, "outside", report["non_relocation_bytes"], "placed", length)
    print("prior", elf.sha(baseline), "two identical objects and two identical linked binaries")
    print("object", src.hex())
    print("target", raw.hex())
    print("linked", b.body("split").hex())
    a = frame(b.obj, "split")
    g = node.frame(va)
    for k in ("range", "cie", "cfa", "personality", "lsda", "sites", "types", "filters"):
        need(a[k] == g[k], "unwind "+k)
    need(g["lsda"] is None and g["range"] == length, "unwind range")
    print("FDE", hex(g["fde"]), "CIE", a["cie"].hex(), "CFA", a["cfa"].hex(), "no LSDA")
    ins, jumps = decode(raw, va)
    need(len(jumps) == count and decode(src, 0)[1] == jumps, "all branch boundaries and edges")
    operands = [i for i in ins if i.mnemonic == "call" or "rip" in i.op_str]
    linked = check_linked(b, "split", src, fields)
    assets, bindings = {}, {}
    for i, r, dest, link in zip(operands, fields, expected, linked, strict=True):
        off = i.address-va+(i.disp_offset or i.imm_offset)
        need(off == r["offset"] and relative(raw, va, off) == dest, "field boundary or target")
        kind = 2 if dest in LOCATIONS else 9 if dest in SLOTS else 4
        name = r["symbol"].removeprefix(".text.")
        need(kind == r["kind"] and i.mnemonic == ("lea" if kind == 2 else "call"), "operand type")
        need(bindings.setdefault(name, dest) == dest, "symbol consistency")
        if kind == 2:
            need(name.startswith(".data.rel.ro") and location(b.read, b.rel, link) == LOCATIONS[dest],
                 "source location")
        else:
            need(ROLES[dest] in name, "callee role")
            if dest not in assets:
                assets[dest] = helper_report(t, b, external, name, dest, ROLES[dest])
        print(f"+{off:#x} kind={kind} {name} -> {dest:#x} linked={link:#x}")
    narrow, alt = elf.functions((W/"narrow"/mode/"debit.o").read_bytes())["split"]
    bad = elf.bp.compare(narrow, raw, elf.strip(alt))
    cmp_at = 538 if keyed else 455
    need(alt == fields and not bad["relocation_qualified"] and
         bad["non_relocation_difference_offsets"] == [cmp_at], "byte-wide tag accepted")
    need(src[cmp_at] == 0x83 and narrow[cmp_at] == 0x80, "dword vs byte")
    print("rejected byte-wide tag", hex(va+cmp_at), "narrow sha256", elf.sha(narrow),
          narrow[cmp_at:cmp_at+5].hex(), "expected", src[cmp_at:cmp_at+5].hex())
    controls(t, va, src, raw, fields, expected)
    print("branches", jumps)
    return src, relocated, dict(placed_sha256=elf.sha(relocated), mode=mode, start=va, end=va+length, target_body_sha256=elf.sha(raw),
                     source_offset=offset, source_body_sha256=elf.sha(src), fde=g["fde"],
                     cie=a["cie"].hex(), cfa=a["cfa"].hex(), symbol="split", prior_bytes=len(baseline),
                     prior_sha256=elf.sha(baseline), narrow_sha256=elf.sha(narrow),
                     narrow_difference=cmp_at, relocations=elf.resolve(fields, raw, va),
                     callers=callers(t, sites, va), jumps=jumps, helpers=list(assets.values()), **report)


def main():
    t, node = elf.Target(), uw.load_target()
    need(elf.sha(t.blob) == TARGET, "node #115")
    print("RE-007 #3916 node #115", TARGET)
    sec = t.secs[".rela.dyn"]
    slots = links(elf.rodata(t, sec["addr"], sec["size"]))
    for slot, va in {**SLOTS, 0x64df730: 0x1680e60, 0x64df6b8: 0x1680e80}.items():
        need(slots[slot] == va and t.fde_extent(va) > 0, "target GOT")
        print("slot", hex(slot), hex(va))
    for va, loc in LOCATIONS.items():
        need(location(lambda a, n: elf.rodata(t, a, n), slots, va) == loc, "target location")
        print("location", hex(va), hex(slots[va]), *loc)
    # Independent checks of the remaining unmatched user constructors and bucket stride.
    for va, checks in [
        (0x26f8030, {0x26f80c6: "imul r8, r8, 0x70",
                     0x26f80ce: "movdqu xmm4, xmmword ptr [r10 + r8 + 0x58]",
                     0x26f80de: "movd xmm5, dword ptr [r10 + r8 + 0x68]"}),
        (0x26f7480, {0x26f74ac: "mov qword ptr [rsp + 0x98], 0",
                     0x26f74b8: "mov qword ptr [rsp + 0xa0], 8",
                     0x26f74c4: "pxor xmm0, xmm0",
                     0x26f74c8: "movdqu xmmword ptr [rsp + 0xa8], xmm0",
                     0x26f74d1: "mov qword ptr [rsp + 0xb8], 0",
                     0x26f74dd: "mov qword ptr [rsp + 0xc0], 8",
                     0x26f74e9: "movdqu xmmword ptr [rsp + 0xc8], xmm0",
                     0x26f74f2: "movdqu xmmword ptr [rsp + 0xd8], xmm0",
                     0x26f7705: "imul rcx, r15, 0x70", 0x26f7766: "imul rax, rdi, 0x70"}),
    ]:
        instructions = {i.address: i for i in MD.disasm(t.read(va, t.fde_extent(va)), va)}
        for pc, want in checks.items():
            op = instructions[pc]
            need(op.mnemonic+" "+op.op_str == want, "entry layout")
            print(hex(pc), op.bytes.hex(), want)
    external = helpers()
    bodies, placed, rows = b"", b"", []
    for keyed in [False, True]:
        body, candidate, row = compare(t, node, external, keyed, len(bodies))
        bodies += body
        placed += candidate
        rows.append(row)
    record = dict(target="node115", target_sha256=TARGET, records=rows)
    for name, data in [("bodies.bin", bodies), ("placed.bin", placed), ("records.json", (json.dumps(record, indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[2:] == ["--write"]:
            (HERE/name).write_bytes(data)
        need((HERE/name).read_bytes() == data, "reproduction " + name)
        print(name, elf.sha(data))


if __name__ == "__main__":
    main()
