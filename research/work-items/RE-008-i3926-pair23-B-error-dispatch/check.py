"""RE-008 #3926. Compare two compact error dispatches and their typed field edges."""
import csv
import hashlib
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OLD = Path("research/work-items/RE-008-i3926-mempool-event-reports")
MEM, RPC = 0x25fbb90, 0x5a72eb0
MARKERS = ["String", "Round", "Validator", "BlockHash", "ConsensusTxHash"]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def require(condition, note):
    if not condition:
        raise ValueError(note)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def decode(b, start):
    ins = {i.address: i for i in MD.disasm(b, start)}
    require(sum(i.size for i in ins.values()) == len(b), ("partial decode", hex(start)))
    return ins


class Target:
    def __init__(self):
        self.fp = open("artifacts/node/115/hl-node", "rb")
        require(hashlib.file_digest(self.fp, "sha256").hexdigest() == DIGEST, "target")
        self.elf = ELFFile(self.fp)
        self.loads = [(s["p_vaddr"], s["p_vaddr"] + s["p_filesz"], s["p_offset"])
                      for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.index = {}
        with open("work/index/node-115-fde.tsv") as fh:
            for row in csv.DictReader(fh, delimiter="\t"):
                if row["section"] == ".text":
                    self.index[int(row["start_va"], 16)] = (int(row["fde_va"], 16), int(row["size"]))
        self.slots = {}
        sym = self.elf.get_section_by_name(".dynsym")
        for va, info, add in iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data()):
            if 0x6433000 <= va < 0x64e2000:
                self.slots[va] = (info & 0xffffffff, sym.get_symbol(info >> 32).name if info >> 32 else add)

    def read(self, va, n):
        off, = [p + va - a for a, b, p in self.loads if a <= va and va + n <= b]
        self.fp.seek(off)
        data = self.fp.read(n)
        require(len(data) == n, hex(va))
        return data

    def body(self, va):
        fde, size = self.index[va]
        pc, extent = unpack_from("<iI", self.read(fde + 8, 8))
        require((fde + 8 + pc, extent) == (va, size), ("FDE", hex(va)))
        return self.read(va, size)

    def location(self, va):
        length, line, column = unpack_from("<QII", self.read(va + 8, 16))
        kind, path = self.slots[va]
        suffix = b"itoa/src/lib.rs" if line == 224 else b"serde_json/src/ser.rs"
        require(kind == 8 and self.read(path, length).endswith(suffix), ("location", hex(va)))
        return line, column


def relocations(elf, sec):
    table = elf.get_section_by_name(".rela" + sec.name)
    if table:
        syms = elf.get_section_by_name(".symtab")
        for r in table.iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            name = s.name or elf.get_section(s["st_shndx"]).name
            yield r["r_offset"], r["r_info_type"], r["r_addend"], name, s


def objects(directory):
    funcs = {}
    for path in sorted(directory.glob("errors.*.o")):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            sec = elf.get_section(s["st_shndx"])
            require(s["st_value"] == 0 and s["st_size"] == sec["sh_size"], s.name)
            funcs[s.name] = elf, sec
    return funcs


def source(funcs, name):
    elf, sec = funcs[name]
    body = sec.data()
    fields = []
    for p, kind, add, sym, ref in relocations(elf, sec):
        require(kind in (2, 4, 9) and add == -4 and body[p:p + 4] == bytes(4), (name, p))
        data = None
        if kind == 2 and isinstance(ref["st_shndx"], int) and not sym.startswith(".text."):
            data = elf.get_section(ref["st_shndx"]).data()[ref["st_value"]:]
        fields.append((p, kind, sym.removeprefix(".text."), data))
    return body, fields


def compiled_model(funcs):
    name, = [s for s in funcs if "ConsensusError$GT$9serialize" in s]
    elf, sec = funcs[name]
    body, links = source(funcs, name)
    table = elf.get_section_by_name(sec.name.replace(".text.", ".rodata."))
    require(table.data() == bytes(184), "object table")
    entries = []
    for p, kind, add, label, _ in relocations(elf, table):
        require(kind == 2 and p == len(entries) * 4 and label == sec.name, ("dispatch", p))
        entries.append(add - p)
    refs = {p: (kind, sym, data) for p, kind, sym, data in links}
    require(refs[26][:2] == (2, table.name), "table base")
    return body, entries, refs


def endpoint(i):
    return i.operands[0].imm if i.operands[0].type == cs.CS_OP_IMM else i.address + i.size + i.disp


def graph(body, start, entries, stops, names, read_label=None):
    """Attribute every byte once by the set of tags reaching its instruction."""
    ins = decode(body, start)
    require(len(set(entries)) == len(entries) == len(names) == 46, "table cardinality")
    require(body[20:26].hex() == "0fb607488d0d" and body[30:39].hex() == "486304814801c8ffe0",
            "byte dispatch")
    hits = defaultdict(set)
    for tag, entry in enumerate(entries):
        todo = [entry]
        exits = set()
        while todo:
            pc = todo.pop()
            require(pc in ins and pc >= start + 39, ("off instruction", hex(pc)))
            if tag in hits[pc]:
                continue
            hits[pc].add(tag)
            i = ins[pc]
            if pc in stops or i.mnemonic == "ret":
                exits.add(pc)
                continue
            if i.mnemonic.startswith("j"):
                require(i.operands[0].type == cs.CS_OP_IMM, "second indirect")
                todo.append(endpoint(i))
                if i.mnemonic == "jmp":
                    continue
            todo.append(pc + i.size)
        require(exits, ("no exit", tag))
        if read_label:
            pc = entry
            for _ in range(32):
                i = ins[pc]
                if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"):
                    break
                require(i.mnemonic not in ("jmp", "call", "ret"), ("early transfer", tag))
                pc += i.size
            else:
                raise ValueError(("no name", tag))
            n = ins[pc + i.size]
            if n.mnemonic == "jmp":
                n = ins[endpoint(n)]
            label = names[tag].encode()
            require(n.mnemonic == "mov" and n.op_str.startswith("edx, ") and n.operands[1].imm == len(label)
                    and read_label(i, len(label)) == label, ("wrong variant", tag))
    totals = Counter()
    for pc, i in ins.items():
        tags = tuple(sorted(hits[pc]))
        require(bool(tags) == (pc >= start + 39), ("unreachable", hex(pc)))
        totals[tags] += i.size
    require(sum(totals.values()) == len(body), "extent")
    return ins, hits, totals


def target_graph(t, a, base, names):
    b = t.body(a)
    require(a + 30 + unpack_from("<i", b, 26)[0] == base, "jump table")
    table = t.read(base, 184)
    entries = [base + d for d, in iter_unpack("<i", table)]
    stops = {0x25fd77c, 0x25fe4de} if a == MEM else set()
    ins, hits, totals = graph(b, a, entries, stops, names,
                             lambda i, n: t.read(i.address + i.size + i.disp, n))
    require({p for p, i in ins.items() if i.mnemonic == "call" and endpoint(i) == 0x64df730} == stops,
            "panic terminals")
    reserve = 0x231e050 if a == MEM else 0x5963a10
    counts = Counter()
    edges = []
    for pc, i in ins.items():
        if i.mnemonic == "call":
            d = endpoint(i)
            counts[d] += 1
            edges.append((hex(pc), hex(d), sorted(hits[pc])))
            if d not in (0x64df730, 0x64df508):
                require(d in t.index, ("callee", hex(d)))
        elif i.mnemonic == "jne":
            require(endpoint(i) == (0x25fd36d if a == MEM else 0x5a747e1), "error exit")
            require(ins[pc - 3].op_str == "rax, rax" and ins[pc - 3].mnemonic == "test", "status")
    require(counts[reserve] == (133 if a == MEM else 129), "reserve count")
    print("target", hex(a), len(b), digest(b), "instructions", len(ins), "table", table.hex())
    print("calls", " ".join(f"{hex(d)}={count}" for d, count in sorted(counts.items())))
    print("tag edges", json.dumps([(p, d, tags) for p, d, tags in edges if int(d, 16) != reserve], sort_keys=True))
    return ins, hits, totals


def compare_dispatch(t, funcs, alt):
    old = json.loads((OLD / "records.json").read_text())["error_map"]
    names = [r["name"] for r in old["labels"]]
    before = (OLD / "unequal.bin").read_bytes()[1636:]
    require(digest(before) == old["object_sha256"] and before[0x773:0x77f].hex() ==
            "5b415c415e415fe900000000", "unresolved object transfer")
    original = graph(before, 0, [r["object_offset"] for r in old["labels"]], {0x77a}, names)[2]
    left = target_graph(t, MEM, 0x5f0c44, names)
    right = target_graph(t, RPC, 0x939740, names)
    for owner, site, dest in [(0x25ed1c0, 0x25ed4de, MEM), (0x25eeb10, 0x25eee2f, MEM),
                              (0x2e21840, 0x2e21a24, MEM), (0x59f6ce0, 0x59f6d88, RPC)]:
        i = decode(t.body(owner), owner)[site]
        require(i.mnemonic == "call" and endpoint(i) == dest, "caller")
        print("caller", hex(owner), hex(site), i.bytes.hex(), hex(dest))
    models = []
    for fs in (funcs, alt):
        b, entries, refs = compiled_model(fs)
        ins, hits, totals = graph(b, 0, entries, set(), names, lambda i, n: refs[i.address + i.size - 4][2][:n])
        require(all(i.mnemonic != "jmp" or i.address + i.size - 4 not in refs for i in ins.values()), "tail")
        calls = [(p, refs[p+i.size-4][1]) for p, i in ins.items() if i.mnemonic == "call"]
        numeric = [(p, sym) for p, sym in calls if "itoa" in sym]
        require(len(numeric) == 1 and hits[numeric[0][0]] == {40, 41}, "numeric sharing")
        print("probe", len(b), digest(b), len(ins), "instructions", len(calls), "calls",
              "numeric", hex(numeric[0][0]), "tags 40+41")
        models.append(totals)
    print("tag-set bytes | old | normal | inline | mempool | rpc")
    tables = [original, *models, left[2], right[2]]
    for tags in sorted(set().union(*tables)):
        label = names[tags[0]] if len(tags) == 1 else ",".join(map(str, tags)) or "dispatch"
        print(label, *(d[tags] for d in tables))
    for ins, hits, _ in (left, right):
        for tag, dest in [(40, (0x2e06970, 0x54282a0)), (41, (0x25fba40, 0x5a5d450))]:
            site, = [p for p, i in ins.items() if i.mnemonic == "call" and endpoint(i) in dest]
            require(hits[site] == {tag}, ("decimal edge", tag))
    for pc in (0x25fd77c, 0x25fe4de):
        require(left[1][pc] == {16}, "panic owner")
    require(left[0][0x25fc008].op_str == "rcx, [rbx + 8]" and left[0][0x25fc060].op_str == "rbx, 0x20",
            "String offsets")
    for j, pc in enumerate((0x25fc050, 0x25fc078)):
        require(endpoint(left[0][pc]) == 0x25a4a60 and left[1][pc] == {16}, "String helper")
        require(left[0][pc + 5].op_str == "byte ptr [rsp + 0x48], 1", "post-field guard")
        require(endpoint(left[0][pc + 10]) == (0x25fd769, 0x25fe4cb)[j], "panic branch")
    require(t.location(0x6433ca0) == (747, 42) and t.location(0x6433cb8) == (768, 42), "guard sites")
    for ins, hits, _ in (left, right):
        for addr, tags in ((0x262ca60, [38, 39, 39, 43]), (0x5073b20, [23, 38, 39, 43])):
            actual = [sorted(hits[p]) for p, i in ins.items() if i.mnemonic == "call" and endpoint(i) == addr]
            if (addr == 0x262ca60) == (ins is left[0]):
                require(sorted(actual) == [[k] for k in tags], "hash field callers")
    return left, right


# Explicit endpoint order, derived independently from the two linked dispatch contexts.
# A shared instruction sequence does not imply a shared destination.
def plans():
    panic, copy = 0x64df730, 0x64df508
    for context, (text, rnd, validator, block, esc, reserve, dec, hx, msg, loc, field, end) in enumerate([
        (0x25a4a60, 0x25b8c60, 0x259da10, 0x2599420, 0x25bf330, 0x231e050,
         0x2e06970, 0x26310e0, 0x5f2167, 0x6433b98, 0x6433ca0, 0x262d3b0),
        (0x509a4c0, 0x50783d0, 0x506d150, 0x5073b20, 0x50a3510, 0x5963a10,
         0x54282a0, 0x4e1c250, 0x91c251, 0x64a1ea0, 0x64baed0, 0x5ab1b50)
    ]):
        guard = [msg, loc, panic]
        yield text, "String", [esc, esc] + guard + 6 * [reserve]
        yield rnd, "Round", [esc, dec, copy] + guard + 5 * [reserve]
        yield validator, "Validator", [esc, hx] + guard + 4 * [reserve]
        yield block, "BlockHash", [esc, hx] + guard + 4 * [reserve]
        if not context:
            yield 0x262ca60, "inline_tx", [esc, hx, msg, field, panic] + 4 * [reserve]
        wrappers = ([None, 0x262ca30, 0x262cde0, 0x262d100, None],
                    [0x5ab1ac0, 0x5ab1b20, 0x5ab1970, 0x5ab19e0, 0x5ab1a50])[context]
        for va, role, dst in zip(wrappers, MARKERS, [text, rnd, validator, block, block], strict=True):
            if va:
                yield va, "variant_" + role, [dst, 0x93a10d if context else msg, field, panic]
        yield end, "end", [0x93a10d if context else msg, field + 24, panic, reserve, reserve]
        yield reserve, "reserve", [0x64df498, 0x5963650 if context else 0x231dc90, 0x64df498]
        yield esc, "escape", [0x64e13d8, 0x64e13e0, copy, 0x64e13e0, reserve, reserve,
                             0x64e13e0, reserve, copy, reserve]
    for va, pairs, loc in [(0x25fba40, 0x5f1383, 0x6433598), (0x2e06970, 0x616eed, 0x6451aa0),
                            (0x54282a0, 0x9254ea, 0x64a7ff0), (0x5a5d450, 0x93aa22, 0x64b84b8)]:
        yield va, "decimal", [pairs] * 3 + [loc, 0x64df848, loc, 0x64df520]


def unwind(elf, sec):
    frame = elf.get_section_by_name(".eh_frame")
    pc, = [p for p, kind, add, name, _ in relocations(elf, frame)
           if kind == 2 and not add and name == sec.name]
    data = frame.data()

    def record(off):
        return data[off:off + 4 + unpack_from("<I", data, off)[0]]

    cie = pc - 4 - unpack_from("<I", data, pc - 4)[0]
    return record(cie), record(pc - 8)


def check_frame(t, va, frame):
    def record(addr):
        return t.read(addr, 4 + unpack_from("<I", t.read(addr, 4))[0])

    c, f = frame
    fde, size = t.index[va]
    tf = record(fde)
    tc = record(fde + 4 - unpack_from("<I", tf, 4)[0])
    require(c[4:].rstrip(b"\0") == tc[4:].rstrip(b"\0") and c[9:12] == b"zR\0",
            ("CIE", hex(va)))
    require(unpack_from("<I", f, 12)[0] == size and f[12:].rstrip(b"\0") == tf[12:].rstrip(b"\0"),
            ("frame", hex(va)))


def typed_sources(fs, inline):
    body, refs = source(fs, "retain_fields")
    require(len(refs) == 10 and [p for p, *_ in refs] == list(range(3, 170, 17)), "marker order")
    roles = MARKERS + ["variant_" + m for m in MARKERS]
    names = {role: sym for role, (_, _, sym, _) in zip(roles, refs, strict=True)}
    for k in MARKERS:
        require("serialize_entry" in names[k] and "serialize_field" in names["variant_" + k], k)
        require(source(fs, names["variant_" + k])[1][0][2] == names[k], ("wrapper", k))
    for key, term in [("end", "SerializeStructVariant$GT$3end17h"),
                      ("escape", "format_escaped_str_contents17h"), ("reserve", "do_reserve_and_handle17h"),
                      ("decimal", "u64$GT$5write17h")]:
        choices = sorted(s for s in fs if term in s)
        require(len({source(fs, name)[0] for name in choices}) == 1, term)
        names[key] = choices[0]
    out = {k: source(fs, name) for k, name in names.items()}
    tx, = [name for name in inline if "serialize_field" in name and len(source(inline, name)[0]) == 430]
    require(tx == names["variant_ConsensusTxHash"], "tx marker")
    out["inline_tx"] = source(inline, tx)
    frames = {k: unwind(*fs[name]) for k, name in names.items()}
    frames["inline_tx"] = unwind(*inline[tx])
    return out, frames


def check_operand(t, kind, symbol, data, dst):
    if kind == 9:
        binding, role = {
            0x64df730: ((8, 0x1680e60), "panicking5panic"),
            0x64df508: ((6, "memcpy"), "memcpy"),
            0x64df520: ((8, 0x1681da0), "add_overflow"),
            0x64df848: ((8, 0x1681e40), "sub_overflow"),
            0x64df498: ((8, 0x141e264), "handle_error"),
            0x64e13d8: ((8, 0x946dcc), "ESCAPE"),
            0x64e13e0: ((8, 0x946ecc), "HEX_DIGITS"),
        }[dst]
        require(t.slots[dst] == binding and role in symbol, (symbol, hex(dst)))
    elif kind == 2:
        if len(data) == 24:
            require(t.location(dst) == unpack_from("<II", data, 16), ("panic coordinate", hex(dst)))
        else:
            require(len(data) in (40, 200) and data == t.read(dst, len(data)), ("literal", hex(dst)))
    else:
        require(kind == 4 and dst in t.index, ("call", hex(dst)))
        terms = {
            "format_escaped_str_contents": (0x25bf330, 0x50a3510),
            "serialize_raw": (0x26310e0, 0x4e1c250),
            "do_reserve_and_handle": (0x231e050, 0x5963a10),
            "finish_grow": (0x231dc90, 0x5963650),
            "u64$GT$5write": (0x2e06970, 0x54282a0),
            "serialize_entry": (0x25b8c60, 0x259da10, 0x2599420, 0x509a4c0, 0x50783d0, 0x506d150, 0x5073b20)
        }
        require(any(term in symbol and dst in targets for term, targets in terms.items()), (symbol, hex(dst)))


def compare_helpers(t, probes, graphs):
    compiled, frames = probes
    totals = Counter()
    covered = set()
    for va, role, destinations in plans():
        raw, links = compiled[role]
        check_frame(t, va, frames[role])
        target = t.body(va)
        require(va not in covered and len(raw) == len(target), ("extent", hex(va), len(raw), len(target)))
        covered.add(va)
        placed = bytearray(raw)
        mask = set()
        fields = []
        for (p, kind, symbol, data), dst in zip(links, destinations, strict=True):
            require(not mask.intersection(range(p, p+4)), "overlap")
            mask.update(range(p, p+4))
            check_operand(t, kind, symbol, data, dst)
            placed[p:p+4] = pack("<i", dst - va - p - 4)
            fields.append(f"{p}/{kind}/{dst:x}")
        require(placed == target, ("placed", hex(va)))
        raw_equal = sum(a == b for a, b in zip(raw, target, strict=True))
        fixed = len(target) - len(mask)
        totals.update(rows=1, bytes=len(target), raw=raw_equal, fixed=fixed, raw_bodies=int(raw == target),
                      relocations=len(links))
        callers = [(hex(pc), sorted(hits[pc])) for ins, hits, _ in graphs
                   for pc, i in ins.items() if i.mnemonic == "call" and endpoint(i) == va]
        require(callers, ("unreferenced", hex(va)))
        print("helper", hex(va), role, len(raw), raw_equal, fixed, digest(raw), digest(target),
              "RELA", *fields, "parent sites", len(callers))
    require(totals == Counter(rows=27, bytes=7486, raw=6807, fixed=6746, raw_bodies=0, relocations=185),
            "helper counts")
    print("helper totals", dict(totals), "all CIE/CFI checks passed")
    # The same text and RELA offsets conceal the wrong panic location.
    bad, wrong = compiled["ConsensusTxHash"]
    good, right = compiled["inline_tx"]
    require(good == bad and [x[:2] for x in wrong] == [x[:2] for x in right], "text control")
    require(unpack_from("<II", wrong[3][3], 16) == (641, 42)
            and unpack_from("<II", right[3][3], 16) == (747, 42), "source control coordinates")
    try:
        check_operand(t, *wrong[3][1:], 0x6433ca0)
    except ValueError as exc:
        require("panic coordinate" in str(exc), "unexpected control failure")
    else:
        raise ValueError("accepted the map panic in the variant")
    print("control 0x262ca60 equal raw bytes", len(good), "and fields", len(right),
          "rejected map 641:42 against variant 747:42")
    # All aligned 35-byte wrappers have identical raw bytes. Their conditional tails must differ.
    a, b = t.body(0x262ca30), t.body(0x262cde0)
    require(a != b and compiled["variant_Round"][0] == compiled["variant_Validator"][0], "tail control")
    require(0x262ca30 + 9 + unpack_from("<i", a, 5)[0] == 0x25b8c60 and
            0x262cde0 + 9 + unpack_from("<i", b, 5)[0] == 0x259da10, "tail destination")
    for symbol in ("variant_Round", "variant_Validator"):
        code = compiled[symbol][0]
        require(code[:5] == bytes.fromhex("803f010f85"), "tail guard")
    print("control 35-byte wrappers: equal text, different jne targets 0x25b8c60 / 0x259da10")


def main(folder):
    t = Target()
    print("RE-008 #3926 Linux x86-64 node #115", DIGEST)
    results = []
    for normal, inline in (("first", "inline1"), ("second", "inline2")):
        fs, alt = objects(folder / normal), objects(folder / inline)
        results.append((typed_sources(fs, alt), compiled_model(fs), compiled_model(alt)))
        if normal == "first":
            graphs = compare_dispatch(t, fs, alt)
    require(results[0] == results[1], "repeat changed")
    print("both repeats agree on selected sections, relocations and tag offsets")
    compare_helpers(t, results[0][0], graphs)
    t.fp.close()


if __name__ == "__main__":
    main(Path(sys.argv[1]))
