"""RE-004 #3908. Static xrefs in Linux x86-64 node 115, run at repository root."""
import bisect
import collections
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

if not __debug__:
    raise SystemExit("Run without -O so that evidence checks are enabled")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
IMAGE = Path("artifacts/node/115/hl-node")
DECODERS = (0x1983790, 0x31669D0)
PARENTS = (0x1A46510, 0x319D240)
TRANSFER = (0x54E6510, 0x54E9610)
CREDIT = (0x54EFCA0, 0x54F1270)
FDE_FILE = Path("work/index/node-115-fde.tsv")
NAME = b"struct UnvalidatedReferenceOracleConfigChange with 5 elements"
PARENT = b"struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements"
FORMAT = b"\x11duplicate field `\xc0\x01`\0"
FIELDS = {0x186B: b"c", 0x18B1: b"r", 0x18F7: b"n", 0x193D: b"m", 0x1980: b"k"}
EXPECTED = {0x117B: 0, 0x13FB: 3, 0x15BE: 4, 0x15E8: 1, 0x16F5: 2}
TABLES = {0x94: 225, 0xD2: 18, 0x4DF: 225, 0x51C: 5}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def raw_count(left, right):
    return sum(x == y for x, y in zip(left, right, strict=True))


class Node:
    def __init__(self):
        with IMAGE.open("rb") as f:
            self.buf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        assert sha(self.buf) == SHA
        # Digest-specific ELF64 section VAs, file offsets and RELA bounds (readelf -SW).
        self.rel = {a: b for a, kind, b in struct.iter_unpack(
            "<QQq", self.buf[0x6BE8:0x6BE8 + 0x163CC8]) if kind == 8}
        self.fde = {}
        with FDE_FILE.open() as f:
            next(f)
            for line in f:
                a, end, _, section, fde, *_ = line.split("\t")
                if section == ".text":
                    self.fde[int(a, 16)] = (int(end, 16), int(fde, 16))
        self.extents = {}

    def read(self, a, n):
        assert 0 < n and a > 0
        off = a - (0x2000 if a >= 0x63F3C20 else 0x1000 if a >= 0x1419300 else 0)
        data = self.buf[off:off+n]
        assert len(data) == n
        return data

    def body(self, a):
        end, fde = self.fde[a]
        assert 0xCA6ED8 <= fde < 0x1418254
        # .eh_frame FDE in this ELF has a pcrel sdata4 initial location.
        start, size = struct.unpack("<iI", self.read(fde+8, 8))
        assert (fde+8+start, size) == (a, end-a)
        value = self.read(a, size)
        self.extents[hex(a)] = dict(fde=hex(fde), end=hex(end), size=size, sha256=sha(value))
        return value

    def code(self, a):
        data = self.body(a)
        code = list(md.disasm(data, a))
        assert code[-1].address + code[-1].size == a + len(data)
        self.extents[hex(a)]["instructions"] = len(code)
        return code

    def text_pair(self, slot, expect):
        length = int.from_bytes(self.read(slot+8, 8), "little")
        assert length == len(expect)
        data = self.read(self.rel[slot], length)
        assert data == expect
        return [hex(slot), hex(self.rel[slot]), length, data.decode()]

    def callers(self, targets):
        # Scan only direct rel32 E8/E9 candidates, then check actual instruction boundaries.
        starts = sorted(self.fde)
        found = collections.defaultdict(list)
        for m in re.compile(b"[\xe8\xe9]").finditer(self.buf, 0x1418300, 0x63EFA00-4):
            va = m.start()+0x1000
            target = va+5+struct.unpack_from("<i", self.buf, m.start()+1)[0]
            if target not in targets:
                continue
            owner = starts[bisect.bisect_right(starts, va)-1]
            hits = [mn for site, size, mn, _ in md.disasm_lite(self.body(owner), owner)
                    if site == va and size == 5 and mn in ("call", "jmp")]
            assert hits == ["call"]
            found[hex(target)].append([hex(owner), hex(va), self.read(va, 5).hex()])
        assert all(len(found[hex(t)]) == (1 if t in (*CREDIT, 0x2C01920) else 6)
                   for t in targets)
        assert not targets.intersection(self.rel.values())
        return found


def pc_field(i, start, end):
    """Return an external rel32 or RIP+disp32 field, never a local branch."""
    if i.bytes[0] in (0xE8, 0xE9) and i.size == 5:
        if start <= i.operands[0].imm < end:
            return None
        kind, pos, dest = "c", 1, i.operands[0].imm
    elif any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
        kind, pos, dest = "d", i.disp_offset, i.address+i.size+i.disp
    else:
        return None
    # RIP uses disp32 even where Capstone 5 reports a prefix-dependent disp_size.
    assert pos and i.address+i.size+struct.unpack_from("<i", i.bytes, pos)[0] == dest
    return i.address-start+pos, kind, dest


def references(code):
    if not code:
        raise ValueError('empty code')
    lo, hi = code[0].address, code[-1].address+code[-1].size
    return {i.address-lo: r for i in code if (r := pc_field(i, lo, hi))}


def table(node, site, count, start, positions):
    data = node.read(site, 4*count)
    offsets = [site+d-start for d, in struct.iter_unpack("<i", data)]
    assert all(d in positions for d in offsets)
    return dict(va=hex(site), entries=count, raw_sha256=sha(data), offsets=offsets)


def witnesses(node, start, parent):
    code = node.code(start)
    refs = references(code)
    idx = {i.address-start: j for j, i in enumerate(code)}
    names, keys, callers = [], [], []
    for offset, value in EXPECTED.items():
        z = idx[offset]
        assert code[z].op_str.startswith("rdx, [rip")
        call = next(i for i in code[z:z+6] if i.mnemonic == "call")
        setting = next(i for i in code[z:z+6] if i.op_str.startswith("esi, "))
        assert setting.op_str == (f"esi, {value}" if value else "esi, esi")
        assert setting.mnemonic == ("mov" if value else "xor")
        names.append([hex(start+offset), value, hex(call.address), hex(call.operands[0].imm),
                      node.text_pair(refs[offset][2], NAME), code[z].bytes.hex()])
    for offset, key in FIELDS.items():
        z = idx[offset]
        assert code[z].op_str.startswith("rax, [rip")
        assert code[z+2].op_str == "qword ptr [rsp + 0x68], 1"
        addr = refs[offset][2]
        assert node.read(addr, 1) == key
        fmt = next(i for i in code[z:z+10] if i.op_str.startswith("rsi, [rip"))
        fmt_addr = refs[fmt.address-start][2]
        assert node.read(fmt_addr, len(FORMAT)) == FORMAT
        keys.append([hex(start+offset), hex(addr), key.decode(), hex(fmt_addr), code[z].bytes.hex()])
    pref = references(node.code(parent))
    for off in [0xD74, 0x13DF]:
        callers.append([hex(parent+off), node.text_pair(pref[off][2], PARENT)])
    assert [off for off, (_, _, d) in pref.items() if d == start] == [0x280, 0xA9E]
    tables = [table(node, refs[o][2], count, start, idx) for o, count in TABLES.items()]
    return dict(expected=names, duplicate_fields=keys, parent=callers, tables=tables), refs


def stripped(data, offsets):
    buf = bytearray(data)
    for p in offsets:
        assert 0 <= p <= len(buf)-4
        buf[p:p+4] = bytes(4)
    return bytes(buf)


def helper_pair(node, p, q):
    left, right = node.body(p), node.body(q)
    if len(left) != len(right):
        return dict(pair=[hex(p), hex(q)], sizes=[len(left), len(right)])
    lp, rp = references(node.code(p)), references(node.code(q))
    assert [(k, v[:2]) for k, v in lp.items()] == [(k, v[:2]) for k, v in rp.items()]
    offsets = [value[0] for value in lp.values()]
    a, b = stripped(left, offsets), stripped(right, offsets)
    diff = [[hex(j), x, y] for j, (x, y) in enumerate(zip(a, b)) if x != y]
    return dict(pair=[hex(p), hex(q)], size=len(left), raw_equal=raw_count(left, right),
                operand_offsets=[hex(j) for j in offsets], remaining=diff,
                changed=[[hex(k), hex(lp[k][2]), hex(rp[k][2])] for k in lp if lp[k] != rp[k]])


def decoder(node):
    (src, left), (dst, right) = [witnesses(node, a, b) for a, b in zip(DECODERS, PARENTS)]
    assert [t["offsets"] for t in src["tables"]] == [t["offsets"] for t in dst["tables"]]
    assert left.keys() == right.keys() and len(left) == 113
    record_file = Path("research/work-items/RE-001-node115-exact-copy-registration/differing.json")
    # The registry is regenerated, so neither the index nor the offset below is stable.
    rec, = [r for r in json.loads(record_file.read_bytes())["records"]
            if (r["twin_start"], r["start"]) == DECODERS]
    assert rec["twin_owner"] == ["action-wire", "vendored-crates"]
    fields = [[v, k, t, right[off][2]] for off, (v, k, t) in left.items()]
    assert fields == rec["referents"]
    offsets = [v for v, *_ in fields]
    assert [[d["offset"], d["width"]] for d in rec["relocations"]] == [[v, 4] for v in offsets]
    assert all(left[o][:2] == right[o][:2] for o in left)
    a, b = map(node.body, DECODERS)
    assert len(b) == len(a) == 7034
    result = {}
    for name in ("compiled_source", "source"):
        source = rec[name]
        with Path(source["path"]).open("rb") as f:
            f.seek(source["offset"])
            value = f.read(source["length"])
        assert sha(value) == source["body_sha256"]
        assert stripped(value, offsets) == stripped(b, offsets) == stripped(a, offsets)
        result[name] = dict(source, equal_to_copy=raw_count(b, value))
    del result["source"]["offset"]
    # Cross-check with the original object metadata, independently of the copy record.
    ref = Path("research/work-items/RE-010-alt-action-deserializers/comparison.json")
    original = json.loads(ref.read_bytes())
    assert original["target_sha256"] == SHA
    obj = original["sources"][284]
    assert obj["relocations"] == rec["relocations"]
    assert obj["source_body_sha256"] == result["compiled_source"]["body_sha256"]
    names = dict(zip(offsets, obj["refers"], strict=True))
    for offset in EXPECTED:
        assert names[left[offset][0]] == ["strings", [NAME.hex()]]
    for offset, key in FIELDS.items():
        assert names[left[offset][0]] == ["bytes", key.hex()]
    for offset, row in zip(TABLES, dst["tables"], strict=True):
        tag, entries = names[left[offset][0]]
        assert tag == "table" and entries[:row["entries"]] == row["offsets"]
    differences = rec["differing_fields"]
    assert len(differences) == 12
    for v, t, u in differences:
        assert [v, "c", t, u] in fields and names[v][0] == "symbol"
    roles = {hex(t): names[v][1] for v, t, u in differences}
    helpers = [helper_pair(node, t, u) for t, u in dict.fromkeys((t, u) for v, t, u in differences)]
    assert len(helpers) == 5
    for p, q in ((0x189F500, 0x30273D0), (0x1885370, 0x300CAE0)):
        l, r = node.code(p), node.code(q)
        assert (l[7 if p == 0x189F500 else 9].mnemonic, r[7 if p == 0x189F500 else 9].mnemonic) == ("mov", "add")
        for code, base, dest in ((l, p, 0x189E140), (r, q, 0x3025E80)):
            assert dest in [addr for _, _, addr in references(code).values()]
            node.body(dest)
    assert node.read(0x3025E88, 3).hex() == "488b07"
    return dict(original=src, copy=dst, comparisons=result, references=fields,
                changed_calls=differences, helper_symbols=roles, helpers=helpers,
                original_metadata_sha256=sha(ref.read_bytes()), raw_twin_equal=raw_count(a, b),
                outside_fields=len(b)-4*len(fields))


def state_diff(x, y):
    """Account for the actual four bytes. Accept only the two observed layout changes."""
    assert x.mnemonic == y.mnemonic and x.size == y.size
    if x.mnemonic == "add" and x.imm_size == 4:
        pos = x.imm_offset
    else:
        pos = x.disp_offset
    assert pos == (y.imm_offset if x.mnemonic == "add" and x.imm_size == 4 else y.disp_offset)
    assert pos and stripped(x.bytes, [pos]) == stripped(y.bytes, [pos])
    a, b = [struct.unpack_from("<i", i.bytes, pos)[0] for i in (x, y)]
    if (a, b) == (0x7C0, 0xB9B):
        assert x.mnemonic == "lea" and x.op_str.startswith("rdi, ")
    else:
        assert a-b == 0xB70 and 0x7C0 <= b <= 0x42AD
    return pos, a, b


def transfer_pair(node, p, q):
    a, b = node.body(p), node.body(q)
    result = dict(recording=hex(p), timed=hex(q), sizes=[len(a), len(b)])
    if len(a) != len(b):
        return result
    l, r = node.code(p), node.code(q)
    lp, rp = references(l), references(r)
    assert lp.keys() == rp.keys()
    changes, states = [], []
    offsets = []
    for x, y in zip(l, r, strict=True):
        k = x.address-p
        assert k == y.address-q and x.size == y.size
        if k in lp:
            i, kind, t = lp[k]
            assert rp[k][:2] == (i, kind)
            offsets.append(i)
            u = rp[k][2]
            if t != u:
                assert x.mnemonic == y.mnemonic == "call"
                if kind == "d":
                    assert (t, u) == (0x64EBC18, 0x64E6AD0)
                    assert (node.rel[t], node.rel[u]) == (0x51FB310, 0x3FBB2A0)
                changes.append([hex(k), hex(t), hex(u), x.bytes.hex(), y.bytes.hex()])
        elif x.bytes != y.bytes:
            pos, old, new = state_diff(x, y)
            offsets.append(k+pos)
            states.append([hex(k), hex(k+pos), hex(old), hex(new), x.bytes.hex(), y.bytes.hex()])
    assert stripped(a, offsets) == stripped(b, offsets)
    assert len(set(offsets)) == len(offsets)
    unbound = [[hex(i.address-p), i.op_str] for i in l
               if i.mnemonic == "call" and i.address-p not in lp]
    result.update(instructions=len(l), raw_equal=raw_count(a, b), register_calls=unbound,
                  reference_count=len(lp), calls=sum(i.mnemonic == "call" for i in l),
                  reference_offsets=[hex(v[0]) for v in lp.values()],
                  changed_refs=changes, layout=states, outside_fields=len(a)-4*len(offsets))
    return result


def accrual(node, start):
    # Positive flag, 0 fifth argument at the central call. In the routed copies
    # the corresponding accumulator selects a literal zero using the same flag.
    if start == 0x2A8A8E0:
        spans = [(0xE, "4c894424184989cf4989d6"),
                 (0xED, "41f6c7014c0f45742418"),
                 (0xFF, "48f7eb4889d048c1e83f48c1fa0b4801c2")]
    else:
        assert start in (0x54E5AA0, 0x54E5C20)
        spans = [(0xE, "4889cb4989d7"), (0xE7, "31c9f6c301480f45d1"),
                 (0xF4, "498b5e184889d84801d0")]
    code = {i.address-start: i for i in node.code(start)}
    for off, expected in spans:
        assert off in code and node.read(start+off, len(expected)//2).hex() == expected
    return [[hex(start+off), value] for off, value in spans]


def transfers(node):
    main = [transfer_pair(node, *pair) for pair in (TRANSFER, CREDIT)]
    assert [len(r["changed_refs"]) for r in main] == [12, 10]
    assert [len(r["layout"]) for r in main] == [29, 18]
    distinct = dict.fromkeys((int(x, 16), int(y, 16))
                             for pair in main for _, x, y, *_ in pair["changed_refs"])
    del distinct[CREDIT]
    helpers = [transfer_pair(node, node.rel.get(x, x), node.rel.get(y, y)) for x, y in distinct]
    traces = []
    for submit, apply, credit in ((0x2C00460, 0x2BFD360, 0x2C01920),
                                  (0x54ECA90, 0x54E6510, 0x54EFCA0),
                                  (0x54EC710, 0x54E9610, 0x54F1270)):
        submit_refs = references(node.code(submit))
        assert submit_refs[0x177][2] == apply
        code = node.code(apply)
        refs = references(code)
        assert refs[0x129C][2] == 0x3BFA910
        assert refs[0x13D6 if apply == 0x2BFD360 else 0x13D3][2] == credit
        assert node.read(apply+0x128F, 5) == b"\xb9\x01\x00\x00\x00"
        credits = [hex(credit+k) for k, (_, _, t) in references(node.code(credit)).items()
                   if t == 0x3BFA910]
        assert len(credits) == 3
        delta = 3 if apply == 0x2BFD360 else 0
        assert node.read(apply+0x12DC, 10).hex() == "b901000000488b7c2410"
        if delta:
            assert node.read(apply+0x12E6, 3).hex() == "4531c0"
        helper = refs[0x12E6+delta][2]
        traces.append(dict(submit=hex(submit), apply=hex(apply), credit=hex(credit),
                           debit=hex(apply+0x129C), balance_calls_in_credit=credits,
                           accrual=[hex(helper), node.read(apply+0x12D4, 23+delta).hex()],
                           selector=accrual(node, helper)))
    node.body(0x3BFA910)
    return dict(roots=main, helpers=helpers, routes=traces)


def negative_controls(node):
    # Modify only in-memory views. Skip the digest layer to exercise the actual check.
    class Changed:
        def __init__(self, va):
            self.va = va
            self.rel = node.rel

        def read(self, a, n):
            data = bytearray(node.read(a, n))
            if a <= self.va < a+n:
                data[self.va-a] ^= 1
            return bytes(data)

        def code(self, a):
            return list(md.disasm(self.read(a, len(node.body(a))), a))

        def body(self, a):
            return self.read(a, len(node.body(a)))

        text_pair = Node.text_pair

    kills = {}
    for label, address in (("name", 0x7959EA+10), ("length", 0x64647E8),
                           ("field", 0x793BEF), ("parent", 0x796B7A+28),
                           ("table", 0x6B7240+3), ("layout", 0x54E6510+0x13D+2),
                           ("event_slot", 0x54EFCA0+0x124D+2), ("selector", 0x54E5B8C+2)):
        mutant = Changed(address)
        try:
            if label == "selector":
                accrual(mutant, 0x54E5AA0)
            elif label == "layout":
                transfer_pair(mutant, *TRANSFER)
            elif label == "event_slot":
                transfer_pair(mutant, *CREDIT)
            else:
                witnesses(mutant, DECODERS[1], PARENTS[1])
        except AssertionError:
            kills[label] = hex(address)
        else:
            raise ValueError(f"surviving control {label}")
    return kills


def main():
    node = Node()
    pair = decoder(node)
    path = transfers(node)
    incoming = node.callers(set(DECODERS + TRANSFER + CREDIT + (0x2BFD360, 0x2C01920)))
    controls = negative_controls(node)
    result = dict(target_sha256=SHA, decoder=pair, transfers=path,
                  direct_calls=incoming, extents=node.extents, controls=controls)
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
