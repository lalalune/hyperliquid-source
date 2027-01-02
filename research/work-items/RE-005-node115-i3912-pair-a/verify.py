"""Static #115 placement of two pretty JSON string-variant writers. Run from root."""
import hashlib
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import subprocess
import sys

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import sections

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).parent
WORK = Path("work/i3912-pair-a")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
sha = lambda b: hashlib.sha256(b).hexdigest()
node = NODE.read_bytes()
assert sha(node) == SHA
sec = {s["name"]: s for s in sections(node)}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def at(va, size, name=".text"):
    s = sec[name]
    off = va - s["address"]
    assert 0 <= off <= s["size"] - size
    i = s["offset"] + off
    return node[i:i+size]


def part(blob, s):
    if isinstance(s["offset"], bool) or isinstance(s["size"], bool) or s["offset"] < 0 or s["size"] <= 0 or s["offset"] + s["size"] > len(blob):
        raise ValueError("section out of blob: %r" % (s,))
    return blob[s["offset"]:s["offset"] + s["size"]]


def obj(blob):
    """Names, bytes and explicit symbol+addend relocations of ELF64 ET_REL."""
    assert unpack_from("<HH", blob, 16) == (1, 62)
    table = sections(blob)
    data = {s["name"]: part(blob, s) for s in table}
    strings = data[".strtab"]
    symbols, funcs = [], {}
    for pos, info, _, ndx, value, n in iter_unpack("<IBBHQQ", data[".symtab"]):
        name = strings[pos:strings.index(b"\0", pos)].decode()
        symbols.append(name or table[ndx]["name"])
        if info & 15 == 2 and ndx and value == 0 and n == table[ndx]["size"]:
            funcs[name] = table[ndx]["name"]

    def rel(section):
        return [(p, info & 0xffffffff, add, symbols[info >> 32])
                for p, info, add in iter_unpack("<QQq", data[".rela" + section])]
    return data, funcs, rel


def unit(b):
    data, funcs, rel = obj(b)
    name, = [n for n in funcs if "3ser10write_text17h" in n]
    esc, = [n for n in funcs if "27format_escaped_str_contents17h" in n]
    section = funcs[name]
    refs = rel(section)
    loc, = [s for _, k, _, s in refs if k == 2]
    assert rel(loc) == [(0, 1, 0, ".rodata.str1.1")]
    assert rel(".eh_frame")[0] == (32, 2, 0, section)
    assert len(data[section]) == 977 and len(refs) == 17
    roles = []
    for pos, kind, add, sym in refs:
        if sym == funcs[esc]:
            role = "escape"
        elif sym.startswith("_ZN5alloc7raw_vec") and "do_reserve_and_handle17h" in sym:
            role = "reserve"
        elif sym == loc:
            role = "location"
        elif sym == PANIC:
            role = "overflow"
        else:
            assert sym == "memcpy"
            role = sym
        assert kind == dict(escape=4, reserve=4, location=2, overflow=9, memcpy=9)[role]
        assert add == -4 and data[section][pos:pos+4] == bytes(4)
        roles.append((pos, kind, add, role))
    return (data[section], roles, data[loc], data[".rodata.str1.1"][:-1],
            data[".eh_frame"][:100], data[funcs[esc]])


def frame(start):
    # Binary search the data-relative index, then decode the actual PC-relative FDE.
    hdr = sec[".eh_frame_hdr"]["address"]
    assert at(hdr, 4, ".eh_frame_hdr") == bytes.fromhex("011b033b")
    lo, hi = 0, unpack_from("<I", at(hdr+8, 4, ".eh_frame_hdr"))[0]
    while lo < hi:
        mid = (lo + hi) // 2
        addr, ptr = unpack_from("<ii", at(hdr+12+8*mid, 8, ".eh_frame_hdr"))
        if addr + hdr < start:
            lo = mid + 1
        elif addr + hdr > start:
            hi = mid
        else:
            f = hdr + ptr
            size, back, delta, n = unpack_from("<IIiI", at(f, 16, ".eh_frame"))
            assert f + 8 + delta == start and n > 0
            return f, f + 4 - back, at(start, n), at(f, size+4, ".eh_frame")
    raise AssertionError(hex(start))


def decode(start):
    b = frame(start)[2]
    ins = list(md.disasm(b, start))
    assert sum(i.size for i in ins) == len(b)
    return ins


def dest(i):
    if i.mnemonic in ("jmp", "call") and i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands):
        return i.address + i.size + i.disp


def placed(addr, which):
    p = HERE.parent / ("RE-002-node115-" + which + "-link")
    report = json.loads((p / "linked-comparison.json").read_bytes())
    assert report["target_sha256"] == SHA
    row, = [r for r in report["records"] if r["id"].endswith(f"-{addr:x}")]
    code = (p / "linked-code.bin").read_bytes()
    assert sha(code) == report["linked_sha256"]
    off = row["offset"]
    b = frame(addr)[2]
    assert b == code[off:off+row["length"]] and sha(b) == row["sha256"]
    return row


def relocate(src, base, fields, bindings):
    out = bytearray(src)
    for off, kind, add, name in fields:
        assert kind in (2, 4, 9) and out[off:off+4] == bytes(4)
        out[off:off+4] = pack("<i", bindings[name] + add - (base + off))
    return bytes(out)


PANIC = "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow"
archive = bytes.fromhex((HERE / "unit.hex").read_text())
src, fields, location, path, unwind, esc = unit(archive)
if sys.argv[1:] == ["--builds"]:
    for run in ("a", "b"):
        f, = (WORK / run).glob("trailing_px.trail*cgu.1.rcgu.o")
        assert unit(f.read_bytes()) == unit(archive)
elif sys.argv[1:]:
    raise SystemExit("optional --builds")
report = dict(sha256=SHA, unit_sha256=sha(archive), source_sha256=sha(src), fields=fields,
              controls={}, windows=[], xrefs=[], unmasked_bytes=1954)
dyn = {}
for slot, info, add in iter_unpack("<QQq", part(node, sec[".rela.dyn"])):
    if slot in (0x64df508, 0x64df520, 0x64df6b8, 0x6493878, 0x64a8078):
        assert slot not in dyn
        dyn[slot] = (info, add)
assert dyn[0x64df508] == ((7 << 32) | 6, 0)
index = unpack_from("<I", part(node, sec[".dynsym"]), 7*24)[0]
assert part(node, sec[".dynstr"])[index:index+7] == b"memcpy\0"
assert dyn[0x64df520] == (8, 0x1681da0) and dyn[0x64df6b8] == (8, 0x1680e80)
report["dynamic"] = {hex(k): [hex(i), hex(a)] for k, (i, a) in dyn.items()}

# The sysroot defines two distinct symbols. Compare both, without assigning
# either original name to a stripped target on the strength of identical code.
libdir = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
core, = libdir.glob("libcore-*.rlib")
member, = [s for s in subprocess.check_output(["ar", "t", core], text=True).splitlines() if s.endswith(".o")]
raw = subprocess.check_output(["ar", "p", core, member])
data, funcs, rel = obj(raw)
other = "_RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add"
a, b = funcs[PANIC], funcs[other]
assert a != b and data[a] == data[b] and rel(a) == rel(b)
literal, fmt = rel(a)
assert literal[:3] == (10, 2, -4) and data[literal[3]] == b"attempt to add with overflow"
assert at(0x46eadd, 28, ".rodata") == data[literal[3]]
assert fmt[:3] == (21, 9, -4) and fmt[3] == placed(0x1680e80, "sysroot-call")["source_symbol"]
panic = relocate(data[a], 0x1681da0, rel(a), {literal[3]: 0x46eadd, fmt[3]: 0x64df6b8})
assert panic == frame(0x1681da0)[2]
report["overflow"] = dict(core_object=sha(raw), sections=[a, b], source=data[a].hex(),
                          fields=rel(a), placed=panic.hex())

registry = json.loads(Path("research/byte-windows/fp-action-wire.json").read_bytes())["windows"]
def previous(addr):
    r, = [r for r in registry if r["start"] == addr]
    body = frame(addr)[2]
    assert r["end"] == addr+len(body) and r["target_body_sha256"] == sha(body)
    source = r["source"]
    off = source["offset"]
    raw = Path(source["path"]).read_bytes()[off:off+len(body)]
    assert sha(raw) == source["body_sha256"]
    return raw, body


before, parent = previous(0x46d4190)
bad = [i for i, (a, b) in enumerate(zip(before, parent, strict=True)) if a != b]
prior = HERE.parent / "RE-005-node115-m-action-wire-a/comparison.json"
prior = json.loads(prior.read_bytes())
assert bad == prior["raw_difference_offsets"] and prior["target_sha256"] == SHA
relbytes = {i for r in prior["object_relocations"] for i in range(r["offset"], r["offset"]+4)}
assert len(relbytes) == 244 and 1080 in bad and not relbytes.intersection(range(1080,1086))
assert before[1080:1083].hex() == "4d3927" and parent[1080:1086].hex() == "498b374c39e6"
report["parent"] = dict(start="0x46d4190", length=len(parent), raw_equal=len(parent)-len(bad),
                        unequal_outside_object_fields=len(set(bad)-relbytes),
                        different_offsets_sha256=sha(b"".join(pack("<I", i) for i in bad)))

# Select the family bindings from the immediate preceding and following FDEs.
# No instruction or displacement in the measured body contributes a binding.
families = [
    (0x4598b80, 0x4598760, 0x4598f60, 0x43bd910, 0x46708b0, 0x6493878),
    (0x532af80, 0x532abf0, 0x532b360, 0x5963a10, 0x50a3510, 0x64a8078),
]
for number, (base, left, right, reserve, escape, loc) in enumerate(families):
    assert (left + len(frame(left)[2]) + 15) & ~15 == base
    assert (base + len(src) + 15) & ~15 == right
    assert "do_reserve_and_handle" in placed(reserve, "sort-reverse")["source_symbol"]
    assert placed(escape, "json-string-writers")["source_sha256"] == sha(esc)
    assert dyn[loc] == (8, 0x449ad3) and at(0x449ad3, len(path), ".rodata") == path
    assert location == pack("<QQII", 0, len(path), 2022, 9)
    assert at(loc, 24, ".data.rel.ro")[8:] == location[8:]
    bindings = dict(reserve=reserve, escape=escape, location=loc, memcpy=0x64df508,
                    overflow=0x64df520)
    witnesses = []
    for anchor in (left, right):
        ins = decode(anchor)
        hits = {}
        for role, va in bindings.items():
            matches = [i for i in ins if dest(i) == va]
            i = matches[0]
            if role in ("reserve", "escape"):
                assert i.mnemonic == "call" and i.bytes[0] == 0xe8
            elif role == "location":
                assert i.mnemonic == "lea" and i.op_str.startswith("rdi,")
                assert dest(ins[ins.index(i)+1]) == bindings["overflow"]
            hits[role] = [hex(i.address), i.bytes.hex(), len(matches)]
        witnesses.append(dict(start=hex(anchor), hits=hits))

    result = relocate(src, base, fields, bindings)
    archived, target = previous(base)
    assert archived == src and target == result
    f, cie, _, fde = frame(base)
    assert at(cie, 24, ".eh_frame") == unwind[:24]
    assert fde == unwind[24:28] + pack("<Ii", f+4-cie, base-f-8) + unwind[36:]
    raw = sum(a == b for a, b in zip(src, target, strict=True))
    assert raw in (911, 920)

    # Re-run placement with a wrong but real family member or GOT slot at
    # each individual site. Also corrupt each fixed byte and each placeholder.
    twin = families[1-number]
    wrong = dict(reserve=twin[3], escape=twin[4], location=twin[5],
                 memcpy=0x64df520, overflow=0x64df6b8)
    changes = []
    for ref in fields:
        role = ref[3]
        alt = relocate(src, base, [ref], wrong)
        trial = relocate(alt, base, [r for r in fields if r != ref], bindings)
        changes.append(sum(a != b for a, b in zip(trial, target, strict=True)))
    assert all(changes)
    rejected = unequal = 0
    for i in range(len(src)):
        edit = bytearray(src)
        edit[i] ^= 1
        try:
            changed = relocate(edit, base, fields, bindings)
        except AssertionError:
            rejected += 1
        else:
            assert changed != target
            unequal += 1
    assert (rejected, unequal) == (68, 909)
    for shift in (-1, 1):
        assert relocate(src, base+shift, fields, bindings) != at(base+shift, len(src))
    report["controls"][hex(base)] = dict(wrong_destination_differences=changes,
        nonzero_placeholders=rejected, fixed_mutations=unequal, shifts=[-1, 1])
    report["windows"].append(dict(start=hex(base), end=hex(base+len(src)), fde=hex(f),
        cie=hex(cie), fde_bytes=fde.hex(), raw_equal=raw, placed_equal=len(result),
        bindings={k: hex(v) for k, v in bindings.items()}, witnesses=witnesses,
        placed_sha256=sha(result), placed_hex=result.hex()))

# Check the five incoming E8/E9 sites from their own FDE starts and check
# the string pointer, length, key and key length in the argument sequence.
for start, site, target, key in [
    (0x46d4190, 0x46d44f0, 0x4598b80, b"px"),
    (0x46b68e0, 0x46b6d6d, 0x4598b80, b"f"),
    (0x46b9320, 0x46babad, 0x4598b80, b"ZZ"),
    (0x53abbf0, 0x53abfa8, 0x532af80, b"f"),
    (0x53bda70, 0x53be719, 0x532af80, b"ZZ"),
]:
    ins = decode(start)
    j, = [k for k, i in enumerate(ins) if i.address == site]
    call = ins[j]
    assert call.bytes[0] == (0xe8 if key == b"px" else 0xe9) and dest(call) == target
    k, = [k for k in range(j-16, j) if ins[k].mnemonic == "lea" and dest(ins[k])
          and at(dest(ins[k]), len(key), ".rodata") == key]
    assert ins[k+1].op_str == f"edx, {len(key)}"
    seq = ins[k-2:k]
    assert any(i.op_str.startswith("rcx, qword ptr") and i.disp == 16 for i in seq)
    assert any(i.op_str.startswith("r8, qword ptr") and i.disp == 24 for i in seq)
    if key == b"px":
        assert ins[k].op_str.startswith("rsi,") and ins[k+2].op_str == "rdi, r14"
    else:
        assert ins[k].op_str.startswith("rax,")
        assert ins[k+2].op_str == "rdi, rsi" and ins[k+3].op_str == "rsi, rax"
    assert dest(next(md.disasm(bytes(call.bytes[:1]) + pack("<i", target-site-4), site))) != target
    report["xrefs"].append(dict(start=hex(start), fde=hex(frame(start)[0]), site=hex(site),
        target=hex(target), key=key.decode(), literal=hex(dest(ins[k])), from_va=hex(seq[0].address),
        bytes=at(seq[0].address, site+5-seq[0].address).hex()))

# Place the incoming PLT32 in three independently compiled parent sections.
# This measures only the transfer instruction, not the rest of each parent.
report["parent_transfers"] = []
for which, start, off, target in [
    ("set-bole-pretty", 0x53abbf0, 953, 0x532af80),
    ("vote-pretty", 0x53bda70, 3242, 0x532af80),
    ("trailingStop", 0x46d4190, 865, 0x4598b80),
]:
    if which == "trailingStop":
        body, refs, old = before, prior["object_relocations"], None
        assert any(r["offset"] == off and "2px7variant" in r["symbol"] for r in refs)
    else:
        packet = HERE.parent / ("RE-005-i3912-" + which)
        doc = json.loads((packet / "census.json").read_bytes())
        assert doc["target_sha256"] == SHA
        row, = [r for r in doc["records"] if r["start"] == start]
        refs = row["relocations"]
        body = (packet / "bodies.bin").read_bytes()
        assert sha(body) == row["source_body_sha256"]
        assert sha(frame(start)[2]) == row["target_body_sha256"]
        if which == "vote-pretty":
            (sym, helper), = [(s,h) for s,h in row["helpers"].items() if h["destination"] == target]
            old = helper["source_bytes"]
        else:
            helper = row["helpers"][hex(target)]
            sym, old = helper["symbol"], helper["source_size"]
        assert "5types4Text" in sym and helper["sites"] == [off]
        assert helper["target_sha256"] == sha(frame(target)[2])
    ref, = [r for r in refs if r["offset"] == off]
    assert (ref["kind"], ref["width"], ref["addend"]) == (4,4,-4)
    op = body[off-1:off+4]
    insn = relocate(op, start+off-1, [(1,4,-4,"writer")], {"writer":target})
    assert insn == at(start+off-1,5)
    report["parent_transfers"].append(dict(site=hex(start+off-1), original=op.hex(),
        placed=insn.hex(), destination=hex(target), prior_text_helper_bytes=old))

print(json.dumps(report, indent=2))
