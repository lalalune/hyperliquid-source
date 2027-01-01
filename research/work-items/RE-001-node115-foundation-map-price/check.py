"""Adapted from RE-002-i3929-elf-price-readers/check.py (MIT). Compare #115 price and signed size readers, visitors, GOT slots and RELRO objects."""
import json
from collections import defaultdict, Counter
from hashlib import sha256
import lzma
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, "tools")
from vaults_registry_i3925 import load, upsert_windows
import byte_progress as bp
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("assertions required")
assert u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
t = u.load_target()
print("Linux AMD64 node #115", u.SHA256)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
audit = Path("research/work-items/RE-002-node115-data-objects/objects.tsv.xz")


EXPECTED_README_MD_EXACT = ['# RE-001 #3906 · Price values in two foundation SmallMap JSON visitors', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Source base 17b489b508. Static analysis only. All ranges use ELF VAs', 'and exclusive ends. Can a typed build reproduce both 620-byte visitors', 'and the 1,638-byte value readers missed by the earlier price model?', '', 'See [the signed size comparison](SIZE.md) for the separate value call at 0x3753156.', '[The follow-up build](READERS.md) tests its usize key, error positions and escape handling together.', '', '## Observations', '', '| Map visitor | Call bytes at +310 | Value reader | visit_seq | Expected | Switch |', '|---|---|---|---|---|---|', '| 0x375b2d0–0x375b53c | 0x375b406 e8453f7b00 | 0x3f0f350–0x3f0f9b6 | 0x3bd07a0 | 0x6474ed8 | 0x7bedc4 |', '| 0x375f960–0x375fbcc | 0x375fa96 e895067b00 | 0x3f10130–0x3f10796 | 0x3bd0490 | 0x6474bb8 | 0x7beecc |', '', 'The earlier [wave 2](../RE-001-node115-foundation-small-map-json-wave2/)', 'model used opaque S8 readers for both operands. The typed build yields', 'the same caller bytes and distinguishes MapKey::deserialize_u64 at', 'field +151 (both call 0x3f4ca70) from a price value at +311. Following', 'the latter compiler relocation selects the full price body in each case.', 'Both callers also select the duplicate-key literal and the same overflow', 'Location at 0x647dd08. [offline.log](offline.log) contains the original', 'calls, all field offsets, compiler symbols, targets, FDEs and counts.', '', 'Both price readers call parse_integer 0x3ef2440 at fields +180 and +524.', 'For the first reader, JE at 0x3f0f411 leads to the parser error path.', 'Both dispatches check signed and unsigned tags. JS at 0x3f0f436 takes', 'the signed negative path. JNS at 0x3f0f590 returns to 0x3f0f43c for', 'the shared nonnegative test. Both fallbacks reach 0x3f0f831 and select', "the same Expected table used for the other invalid type. Each table's", 'RELATIVE slot at +24 selects 0x3c4cea0 with the NonZeroU64 for PxPriv', 'template. The visit_seq field +168 independently agrees with the table.', '', 'The signed conversion error (0x3bd0080), signed zero (0x3bd00d0) and', 'unsigned zero (0x3bd0860) all call 0x46f3350. The first two have equal', 'instructions outside relocations. Their Display slots and format strings', 'separate them. These checks constrain the visitor paths. They do not', 'establish that the JSON parser can emit every input tag and value.', '', '## Build and comparison', '', '[build.sh](build.sh) extends the MIT wave 2 model with [price.rs](price.rs)', 'adapted from [the price probe](../RE-002-i3929-elf-price-readers/build.sh)', 'and [RE-004](../RE-004-node115-priv-qty-visitors/). It puts two price', 'types and a u64 newtype in the pairs crate. The consumer retains the', 'specialized error helpers and drop users. The scratch lock uses only', 'local crates, serde 1.0.229 and vendored serde_json 1.0.152 with an', 'explicit path remap. Rust 1.95.0, LLVM 22.1.2, O3, overflow checks,', 'ThinLTO and four consumer codegen units. No executable runs. The name', 'Market, wrapper names, default of one, extra users and crate partition', 'are probe choices. Neither public wrapper identity nor an original', 'build graph follows from the matches.', '', 'A bare u64 key and consumer-local price types gave 587-byte visitors', 'and 1,598-byte prices at 16 units. Keeping the error specializations in', 'pairs at four consumer units gave 1,642-byte prices with indirect calls.', 'Moving those users into the consumer yielded the comparisons below.', 'The 1,598-byte reader at 0x269c7a0 fails the final model.', '', 'Two clean builds reproduce [records.json](records.json), [body.bin](body.bin)', 'and the log. Both price symbols produce one distinct unplaced body.', 'The two disjoint price FDEs give 2,957/3,276 bytes raw, 2,940/2,940', 'outside 84 four-byte PC32, PLT32 or GOTPCREL fields with addend −4.', 'Only these two intervals are candidates in fp-assets, following the', '[earlier PxPriv allocation](../RE-002-i3929-elf-price-readers/).', 'The two foundation callers give 1,142/1,240 raw and 1,128/1,128', 'outside 28 fields. They retain their original registrations.', '', '[check.py](check.py) adapts the earlier price comparator. It checks', 'each operand against an instruction boundary, reconstructs both', '33-entry switch tables and compares 136 bytes in two Expected tables', 'and three panic Locations with five RELATIVE slots. It rejects shortened', 'bodies, opcode flips, shifted tables and literals, wrong addends and', 'missing data relocations. A low-bit change in each of six masked', 'fields per reader passes masking and changes the decoded destination.', 'The alternative price body passes the code mask but selects the wrong', 'table. Neither wrapper assignment is unique from instruction bytes.', '', '## Gaps', '', 'The two callers and two readers have matching frame comparisons.', 'Of 20 distinct code matches, 19 frames agree and 0x141e3a0 differs in', 'padding. The key helper is 175 vs 184 bytes. The log also gives eight', 'other mismatches, including both sequence visitors (258 vs 192),', 'parse_integer (391 vs 390) and parse_str (1,069 vs 619). The checker', 'recompares separate registered builds for these nine helpers. Six', 'are raw equal, three qualify outside relocation fields. The combined', 'build still misses them. The remaining map calls, transitive helper', 'operands, LSDA, allocator and integrated link remain open. No gate', 'or whole-component denominator changes. Next isolate the extra', 'sequence visitor code and the MapKey error-tag return.', '', '## Replay', '', 'Run from repository root on Linux x86-64 with Python 3.12 and Capstone 5.', 'Use fresh output paths. The comparison mode works before registration.', 'Use --check in its place to require the registry and its pins.', '', '```sh', 'set -eu', 'p=research/work-items/RE-001-node115-foundation-map-price', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'for out in work/mapPriceA work/mapPriceB; do', '    bash "$p/build.sh" "$out"', '    python3 -B "$p/check.py" "$out" --compare > "$out.log"', '    cmp "$p/offline.log" "$out.log"', 'done', 'python3 -B tools/byte_window_overlaps.py', 'python3 -B -m pytest -q tests/test_foundation_small_map_json_wave2_115.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['147c6465af0bf591d5642b35095eeb4f82b345cbb9953d753044f6e6cf8b4b36  README.md', '50196bcae94c64e714959ea95f5e1a29ce5a3dd450bf8f930fb9a8e3983bb104  build.sh', '5f38a3419112a41b2a09559ab27bf9fe9f7cc2d1e26daced354ac9c8c030ed1c  price.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '2ab0d4ddb8d4364605cd0bb43a89d973c53465815f3720734946b3b6cf90ff78  records.json', 'fc6e3f72c01ab158470399d72a21f263ae1a936ce4ef8eb0bd3d8cc1706f266a  body.bin', 'e5ab213e32b5c714cec8622bea03ffa6a8f796afd81d725eeea313b269641435  offline.log', 'a400fd6240deec1a54c1bec3ccc556b46906bb502c0fddb5b3722c552371cf1f  SIZE.md', '2f88ff21385042b49ddfc95f7bfdffb8be828dcbf73b93de018e016967dfa117  build-size.sh', '77e66ab8fa58e98f784f20b1e8bb91ef8ff560375d923d9861cd707ea62ad96e  size.bin', '3d334f815eb16ad1928de64d81c3f54d297f0d2af75543fee8b464d2afd24b99  size.json', '30abc25757efa7fe52abcc1cf8df80ffca4fa48d187a29a941822803bf03dfe6  size.log', '492ae947d803b3f52a1b097d0ddc5f98d6d17a1c58c298a2246b06ee93829190  extra-io.log', '4fb3ec0b03b348f61bc55fc7cf9eae933bab971f3a3b56e29f85b0959edbf7b9  READERS.md', '09a36efe13016ee09f103afe24f9788fec36196d8b6482444199c7d9068b5dd2  build-readers.sh', '1021d56e788435b321764459dba2b3a1d12962e07719f3cd90f7c234886b0c95  readers.log', '5a7fd5ae8504aad67945f7cd28d9308328326423631967dabfd5abaead2706d9  original-memchr.log', '3729d245f272ccd873bab254d4007b46cfcf0a69327d5c01c0a97b2d7c6fb678  no-raw.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def raw(sec, va, n):
    at = t._offset(sec, va)
    assert t._offset(sec, va+n-1) == at+n-1
    return t.data[at:at+n]


def body(f):
    return t.body(f, t.fdes[f]["end"]-f)


def same(o, s, f):
    return (f in t.fdes and all(r in (2, 4, 9) for r, _, _ in o.relocations(s).values())
            and u.same_code(o.section(s), [(k, 4) for k in sorted(o.relocations(s))], body(f)))


def resolve(o, i):
    _, _, s, x, _ = o.syms[i]
    if s:
        return (o, s) if x == 0 else None
    refs = index.get((o.group, o.symbol(i)), [])
    if len(refs) == 1:
        return refs[0]
    return None


assert sha256(audit.read_bytes()).hexdigest() == "c54a35311bb02f2216852af463835d4f17c5f443daac8d6954b18e4aa8e0ef8b"
sec = t.secs[".rela.dyn"]
dynamic = {}
for address, info, add in struct.iter_unpack("<QQq", raw(".rela.dyn", sec["address"], sec["size"])):
    assert address not in dynamic
    dynamic[address] = (info, add)
header = struct.pack("<QQQQ", 0, 0, 1, 0)
root = Path(sys.argv[1])
index = defaultdict(list)
objects = []
for path in sorted(root.glob("*/release/deps/*.rcgu.o")):
    if "no-opt" in path.name or "pre-lto" in path.name:
        continue
    obj = u.Object(path.read_bytes())
    obj.group = path.relative_to(root).parts[0]
    obj.name = obj.group + "/" + path.name
    objects.append(obj)
    for pos, typ, s, x, n in obj.syms:
        if typ in (1, 2) and s and n and x == 0 and n == len(obj.section(s)):
            index[obj.group, obj.text(pos)].append((obj, s))


def pc(f, k):
    return f+k+4+struct.unpack_from("<i", body(f), k)[0]


def check_data(a, o, s, j, ptr):
    b = o.section(s)
    got = raw(".data.rel.ro", a, len(b))
    slot = {a+k: dynamic[a+k] for k in range(len(b)) if a+k in dynamic}
    rel = dict(offset=j, kind=8, addend=ptr)
    result = bp.compare_data(b, got, [rel], slot, a)
    assert result["raw_equal"] and result["relocation_qualified"]
    bad = got[:8]+bytes([got[8] ^ 1])+got[9:]
    assert not bp.compare_data(b, bad, [rel], slot, a)["relocation_qualified"]
    for candidate, refs in ((got[:-1], [rel]), (got, []), (got, [dict(rel, addend=ptr+1)])):
        try:
            bp.compare_data(b, candidate, refs, slot, a)
        except ValueError:
            continue
        raise AssertionError("corruption accepted")
    if a not in data:
        print("D", hex(a), b.hex(), j, hex(ptr), prior[a])
        data[a] = result
    assert result == data[a]


field_types = Counter()
hashes = set()


def check_code(f, o, s):
    assert same(o, s, f)
    dst, src = body(f), o.section(s)
    fields = sorted(o.relocations(s))
    masks = [(j, 4) for j in fields]
    assert len({i for k in fields for i in range(k, k+4)}) == 4*len(fields)
    assert not u.same_code(src, masks, dst[:-1])
    assert not u.same_code(src, masks, bytes([dst[0]^1])+dst[1:])
    if f in code:
        assert code[f][0] == u.cause(o.frame(s, 0), t.frame(f))
    else:
        operands = set()
        md.detail = True
        for ins in md.disasm(dst, f):
            if ins.disp_size == 4 and "[rip " in ins.op_str:
                operands.add(ins.address-f+ins.disp_offset)
            if ins.imm_size == 4 and (ins.group(capstone.CS_GRP_JUMP) or ins.group(capstone.CS_GRP_CALL)):
                operands.add(ins.address-f+ins.imm_offset)
        assert ins.address + ins.size == f + len(dst)
        assert set(fields) <= operands
        cause = u.cause(o.frame(s, 0), t.frame(f))
        eq = sum(a == b for a, b in zip(dst, src))
        print("F", hex(f), hex(t.fdes[f]["end"]), hex(t.fdes[f]["fde"]), cause,
              sha256(src).hexdigest(), sha256(dst).hexdigest(), eq, len(fields), ",".join(map(str, fields)) or "-")
        code[f] = cause, eq, len(fields)
        if sys.argv[3:] == ["readers"]:
            hashes.add(sha256(src).digest())
            for k, (kind, sym, addend) in sorted(o.relocations(s).items()):
                field_types[kind, addend] += 1
                damaged = bytearray(dst)
                damaged[k] ^= 1
                assert u.same_code(src, masks, damaged)
                assert not u.same_code(src, [m for m in masks if m[0] != k], dst)
                assert damaged[k:k+4] != dst[k:k+4]


prior = {}
with lzma.open(audit, "rt") as rows:
    for row in rows:
        va, size, kind, compared, owner = row.split("\t")
        a = int(va, 16)
        prior[a] = int(compared)
# A pooled string can occupy a nonzero subrange of a data section.
pool = defaultdict(list)
for o in objects:
    for pos, typ, s, x, n in o.syms:
        if typ == 1 and s and n and o.text(pos):
            pool[o.text(pos)].append((o, s, x, n))


def data_ref(o, s, k):
    r, i, add = o.relocations(s)[k]
    assert (r, add) == (2, -4)
    _, _, d, x, n = o.syms[i]
    if d:
        return o.section(d)[x:x+n] if n else o.section(d)[x:]
    (q, d, x, n), = pool[o.symbol(i)]
    return q.section(d)[x:x+n]


def location(o, s, a):
    b = o.section(s)
    assert len(b) == 24 and sorted(o.relocations(s)) == [0]
    kind, i, add = o.relocations(s)[0]
    _, _, ps, off, _ = o.syms[i]
    assert kind == 1 and ps and off+add >= 0
    zero, n, line, col = struct.unpack("<QQII", b)
    ptr = dynamic[a][1]
    path = o.section(ps)[off+add:off+add+n]
    assert not zero and path == raw(".rodata", ptr, n) != raw(".rodata", ptr+1, n)
    assert path.startswith(b"/home/ubuntu/hl/code_Mainnet/z_vendor/")
    check_data(a, o, s, 0, ptr)
    locations[a] = path.decode(), line, col
    return line, col


data, code, locations = {}, {}, {}
# Resolve the lazy-binding jump through the ELF's symbol index.
stub = raw(".plt", 0x63f0a50, 6)
assert stub[:2] == bytes.fromhex("ff25")
slot = 0x63f0a56+struct.unpack_from("<i", stub, 2)[0]
section = t.secs[".rela.plt"]
entries = struct.iter_unpack("<QQq", raw(".rela.plt", section["address"], section["size"]))
(info, delta), = [(info, delta) for at, info, delta in entries if at == slot]
assert slot == 0x64ee178 and (info & 0xffffffff, delta) == (7, 0)
symbol = list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0]
assert symbol == "_Unwind_Resume"
print("PLT", stub.hex(), hex(slot), info >> 32, symbol)

# (vtable, a containing caller FDE, call site)
assert sys.argv[3:] in ([], ["size"], ["extra-io"], ["readers"], ["original-memchr"], ["no-raw"])
size = len(sys.argv) == 4
sites = {0x4217720: (0x6483378, 0x3753020, 0x3753156)} if size else {
    0x3f0f350: (0x6474ed8, 0x375b2d0, 0x375b406),
    0x3f10130: (0x6474bb8, 0x375f960, 0x375fa96),
}
def jump_table(f, o, s, field=280):
    # Only test the reader's own dispatch. No .rodata registration.
    addr = pc(f, field)
    q, d = resolve(o, o.relocations(s)[field][1])
    assert q == o and q.section(d) == bytes(132)
    fields = q.relocations(d)
    assert sorted(fields) == list(range(0, 132, 4))
    starts = {a for a, *_ in md.disasm_lite(body(f), f)}
    placed = bytearray()
    delta = []
    for j, (r, i, add) in sorted(fields.items()):
        assert r == 2 and resolve(q, i) == (o, s)
        off = add-j
        assert f+off in starts
        delta.append(off)
        placed.extend(struct.pack("<i", f+off-addr))
    assert placed == raw(".rodata", addr, 132) != raw(".rodata", addr+4, 132)
    assert len(set(delta)) == 6
    assert [i+91 for i, x in enumerate(delta) if x != delta[1]] == list(b"[fnt{")
    print("switch", hex(f), hex(addr), sha256(placed).hexdigest(), delta)


def reader_edges(reader, key):
    def child(ref, offset):
        obj, sec = ref
        r, sym, add = obj.relocations(sec)[offset]
        assert add == -4 and r in (2, 4, 9)
        return resolve(obj, sym)

    def detector(slot, ref):
        # Follow the GOT to the initial function pointer, before any dynamic dispatch.
        storage, start, sse, avx = {
            0x64eb010: (0x64fdc08, 0x47562d0, 0x4756370, 0x4756330),
            0x64eb018: (0x64fdc00, 0x4756570, 0x47569d0, 0x47565d0),
        }[slot]
        assert dynamic[slot] == (8, storage) and dynamic[storage] == (8, start)
        q, d = ref
        assert q.section(d) == raw(".data", storage, 8) == bytes(8)
        ((zero, (kind, sym, add)),) = q.relocations(d).items()
        assert (zero, kind, add) == (0, 1, 0)
        probe = resolve(q, sym)
        check_code(start, *probe)
        assert pc(start, 70) == slot and child(probe, 70) == ref
        for j, dest in [(27, sse), (63, avx)]:
            assert pc(start, j) == dest
            check_code(dest, *child(probe, j))
        # The two detectors have the same shape. Their dispatch arguments differ.
        twin = 0x47562d0 if start == 0x4756570 else 0x4756570
        assert same(*probe, twin) and pc(twin, 70) != slot and pc(twin, 27) != sse
        print("dispatch", *map(hex, (slot, storage, start, sse, avx, twin)))

    num = child(key, 55)
    assert pc(0x3f4ca70, 55) == 0x3ef3110 and pc(0x3f4c9b0, 55) == 0x3ef2dc0
    assert "5implsj" in key[0].symbol(key[0].relocations(key[1])[55][1])
    assert same(*num, 0x3ef2dc0)
    for offset, va, ptr, label in [(284, 0x5c54bd0, 0x44f07a, b"invalid type: "),
                                   (370, 0x5c54c30, 0x446a6b, b"invalid value: ")]:
        error = child(num, offset)
        assert dynamic[pc(0x3ef3110, offset)] == (8, va)
        assert same(*error, 0x5c54bd0) and same(*error, 0x5c54c30)
        template = bytes([len(label)]) + label + b"\xc0\x0b, expected \xc0\0"
        assert pc(va, 75) == ptr
        assert data_ref(*error, 75) == raw(".rodata", ptr, len(template)) == template
        wrong = 0x44f07a if offset == 370 else 0x446a6b
        assert raw(".rodata", wrong, len(template)) != template
        print("template", hex(va), hex(ptr), template)
    peek = child(reader, 143)
    roots = [(0x3ef3110, num), (0x3ef1a90, peek), (0x3ef3450, child(reader, 1292)),
             (0x5c56920, child(peek, 39)), (0x5c56b60, child(reader, 397))]
    for start, (obj, sec) in roots:
        check_code(start, obj, sec)
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            a = dest = pc(start, k)
            name = obj.symbol(sym)
            ref = child((obj, sec), k)
            if r == 9:
                info, dest = dynamic[a]
                assert raw(".got", a, 8) == bytes(8)
                if name == "memcpy":
                    assert a == 0x64df508 and (info & 0xffffffff, dest) == (6, 0)
                    assert list(t._symtab(".dynsym", ".dynstr"))[info >> 32][0] == name
                else:
                    assert info == 8
            print("binding", hex(start), k, r, hex(a), hex(dest), name)
            if name == "memcpy":
                continue
            if a in (0x64eb010, 0x64eb018):
                assert r == 9
                detector(a, ref)
            elif a in (0x646d730, 0x647b270):
                assert start == 0x3ef3110 and r == 2
                q, d = ref
                assert q.section(d) == header and sorted(q.relocations(d)) == [24]
                kind, i, delta = q.relocations(d)[24]
                assert (kind, delta) == (1, 0)
                check_data(a, q, d, 24, 0x38db760)
                fmt = resolve(q, i)
                check_code(0x38db760, *fmt)
                assert pc(0x38db760, 14) == 0x94518f
                assert data_ref(*fmt, 14) == raw(".rodata", 0x94518f, 5) == b"usize"
                other = {0x646d730: 0x646b0f0, 0x647b270: 0x647b210}[a]
                assert pc(0x3ef2dc0, k) == other and dynamic[other+24] == (8, 0x38db960)
                assert pc(0x38db960, 14) == 0x94518c and raw(".rodata", 0x94518c, 3) == b"u64"
                assert not same(*fmt, 0x38db960)
                print("key", hex(a), "usize", hex(other), "u64")
            elif r == 2:
                location(*ref, a)
            elif name == "_Unwind_Resume":
                assert r == 4 and dest == 0x63f0a50
            elif dest == 0x3f3c090:
                assert "ErrorCode" in name and not same(*ref, dest)
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))
            else:
                check_code(dest, *ref)


windows, mismatches, got = [], {}, {}
checked = set()
for f, (table, caller, ip) in sites.items():
    assert (ip, 5, "call", hex(f)) in md.disasm_lite(body(caller), caller)
    print("caller", hex(caller), hex(t.fdes[caller]["end"]), hex(t.fdes[caller]["fde"]),
          hex(ip), body(caller)[ip-caller:ip-caller+5].hex(), hex(f))
    label = "3qty2Px" if caller == 0x375b2d0 else "5other7OtherPx"
    if size:
        label = "5sizes3Szi"
    [(co, cs)] = [(obj, sec) for obj in objects for names, sec, x, n in obj.functions()
                  if n == 620 and not x and "9visit_map" in names[0] and label in names[0]]
    check_code(caller, co, cs)
    assert "6MapKey" in co.symbol(co.relocations(cs)[151][1])
    assert "deserialize_u64" in co.symbol(co.relocations(cs)[151][1])
    assert pc(caller, 151) == 0x3f4ca70
    assert pc(caller, 311) == f and ip-caller == 310
    o, s = resolve(co, co.relocations(cs)[311][1])
    for off, (kind, index_id, addend) in sorted(co.relocations(cs).items()):
        print("map", hex(caller), off, kind, addend, hex(pc(caller,off)), co.symbol(index_id))
    # Distinct table choices distinguish identical unplaced code.
    if not size:
        alternate = next(g for g in sites if g != f)
        assert same(o, s, alternate) and pc(alternate, 835) != table
    assert pc(caller, 568) == 0x647dd08
    assert data_ref(co, cs, 538)[:13] == raw(".rodata", pc(caller, 538), 13) == b"duplicate key"
    key_obj, key_sec = resolve(co, co.relocations(cs)[151][1])
    assert len(key_obj.section(key_sec)) == 175 and len(body(0x3f4ca70)) == 184
    print("key mismatch", hex(caller), "0x3f4ca70", len(body(0x3f4ca70)), 175)
    if size and sys.argv[3] == "extra-io":
        assert sys.argv[2] == "--compare"
        src = o.section(s)
        assert not same(o, s, f) and len(src) == 1724
        assert src[0x59a:0x59e] == bytes.fromhex("498b7f08")
        assert body(f)[0x59a:0x5a1] == bytes.fromhex("4c89ff4883c708")
        print("extra io users", hex(f), len(src), sha256(src).hexdigest(),
              src[0x59a:0x59e].hex(), body(f)[0x59a:0x5a1].hex())
        sys.exit()
    if size:
        check_code(f, o, s)
        assert code[f] == ("equal", 1563, 43) and code[caller] == ("equal", 571, 14)
        assert len(o.section(s)) == 1727 and all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))
        assert pc(f, 245) == 0x7c7738
        jump_table(f, o, s, 245)
        assert pc(f, 196) == pc(f, 530) == 0x3ef2440
        assert pc(f, 325) == pc(f, 631) == 0x3f4cb30
        assert pc(f, 466) == 0x3fbc6a0 and "deserialize_i64" in o.symbol(o.relocations(s)[466][1])
        assert pc(f, 608) == 0x41fbb80 and pc(f, 1362) == 0x45a8f80
        assert pc(f, 1039) == 0x42327b0 and pc(f, 1442) == 0x4232440
        ops = {a: (m, args) for a, _, m, args in md.disasm_lite(body(f), f)}
        assert ops[0x4217971] == ("test", "r14, r14")
        assert ops[0x4217974] == ("jns", "0x4217a02")
        assert ops[0x421797f] == ("call", "0x41fbb80")
        assert ops[0x4217cbd] == ("add", "rdi, 8")
        assert pc(f, 951) == pc(f, 1350) == pc(f, 1409) == table
        q, d = resolve(o, o.relocations(s)[951][1])
        assert q.section(d) == header and sorted(q.relocations(d)) == [24]
        kind, i, add = q.relocations(d)[24]
        assert (kind, add) == (1, 0)
        fmt = 0x4229970
        check_data(table, q, d, 24, fmt)
        refs = [(f, o, s), (caller, co, cs), (fmt, *resolve(q, i)),
                (0x41fbb80, *resolve(o, o.relocations(s)[608][1]))]
        for g, obj, sec in refs[2:]:
            check_code(g, obj, sec)
            k = 37 if g == fmt else 25
            want = (b"\x03i64\xc0\x0c for SziPriv\0" if g == fmt else
                    b"\x0einvalid value \xc0\x1e for SziPriv when visiting u64\0")
            assert data_ref(obj, sec, k)[:len(want)] == raw(".rodata", pc(g, k), len(want)) == want
            print("literal", hex(pc(g, k)), want)
        assert not same(o, s, 0x4216900) and not same(o, s, 0x4217050)
        for k in o.relocations(s):
            damaged = bytearray(body(f))
            damaged[k] ^= 1
            assert u.same_code(o.section(s), [(j, 4) for j in sorted(o.relocations(s))], damaged)
            assert f+k+4+struct.unpack_from("<i", damaged, k)[0] != pc(f, k)
        print("masked destination changes", hex(f), len(o.relocations(s)))
        windows.append((f, (o, s), "JSON signed size reader via SziPriv, public wrapper unresolved"))
        assert "invalid_length" in o.symbol(o.relocations(s)[1362][1])
        refs = refs[:2] + [(0x45a8f80, *resolve(o, o.relocations(s)[1362][1])),
                           (0x4232440, *resolve(o, o.relocations(s)[1442][1]))]
        assert pc(0x45a8f80, 29) == 0x64df6c8 and dynamic[0x64df6c8] == (8, 0x1689420)
        assert pc(0x45a8f80, 51) == 0x452a050 and pc(0x45a8f80, 73) == 0x46f32c0
    else:
        check_code(f, o, s)
        assert raw(".text", f, len(body(f))) == body(f)
        windows.append((f, (o, s), "JSON nonzero price reader via PxPriv, public wrapper unresolved"))
        assert len(o.relocations(s)) == 42
        assert not same(o, s, 0x269c7a0)
        assert code[f][0] == code[caller][0] == "equal"
        # Verify both paths out of the number parser on instruction boundaries.
        decoded = {a-f: (m, args) for a, _, m, args in md.disasm_lite(body(f), f)}
        assert decoded[0xc1] == ("je", hex(f+0x21b))
        assert decoded[0xe6] == ("js", hex(f+0x246))
        assert decoded[0x240] == ("jns", hex(f+0xec))
        assert decoded[0xd8] == decoded[0x232] == ("jne", hex(f+0x4e1))
        assert pc(f, 180) == pc(f, 524) == 0x3ef2440
        print("dispatch", hex(f), [hex(f+j) for j in (0xc1, 0xe6, 0x240, 0x4e1)])
        assert all(o.section(s)[k:k+4] == bytes(4) for k in o.relocations(s))
        jump_table(f, o, s)
        seq, zero, unsigned, neg = [pc(f, k) for k in (348, 253, 1304, 588)]
        assert (zero, unsigned, neg) == (0x3bd00d0, 0x3bd0860, 0x3bd0080)
        assert seq == {0x3f0f350: 0x3bd07a0, 0x3f10130: 0x3bd0490}[f]
        assert pc(f, 835) == pc(f, 1262) == pc(seq, 168) == table
        q, d = resolve(o, o.relocations(s)[835][1])
        assert q.section(d) == header and sorted(q.relocations(d)) == [24]
        kind, i, add = q.relocations(d)[24]
        assert (kind, add) == (1, 0)
        fmt = dynamic[table+24][1]
        check_data(table, q, d, 24, fmt)
        refs = [(f, o, s), (seq, *resolve(o, o.relocations(s)[348][1])),
                (zero, *resolve(o, o.relocations(s)[253][1])),
                (unsigned, *resolve(o, o.relocations(s)[1304][1])),
                (neg, *resolve(o, o.relocations(s)[588][1])), (fmt, *resolve(q, i))]
        assert fmt == 0x3c4cea0
        assert pc(zero, 13) == pc(unsigned, 13) == 0x64e0a98 and pc(neg, 13) == 0x64e0bc8
        assert all(pc(a, 52) == 0x46f3350 for a in (zero, neg, unsigned))
        # These two helpers have identical instructions outside relocations.
        # Check the actual signed and unsigned destinations independently.
        assert same(*refs[2][1:], neg)
        assert pc(neg, 25) != pc(zero, 25)
        for k in (348, 253, 835, 1262, 1304, 588):
            damaged = bytearray(body(f))
            damaged[k] ^= 1
            assert u.same_code(o.section(s), [(j, 4) for j in sorted(o.relocations(s))], damaged)
            assert f+k+4+struct.unpack_from("<i", damaged, k)[0] != pc(f, k)
        print("masked destination changes", hex(f), 6)
        print("path", *map(hex, (f, seq, neg, zero, unsigned, table, fmt)))
    for g, obj, sec in refs:
        if not same(obj, sec, g):
            print("miss", hex(g), len(body(g)), len(obj.section(sec)), obj.section_name(sec))
            mismatches[g] = len(body(g)), len(obj.section(sec))
            continue
        check_code(g, obj, sec)
        if g in checked:
            continue
        checked.add(g)
        print("source", hex(g), obj.name, sec, obj.section_name(sec))
        for k, (r, sym, add) in sorted(obj.relocations(sec).items()):
            assert r in (2, 4, 9) and add == -4
            name, ref = obj.symbol(sym), resolve(obj, sym)
            a = dest = pc(g, k)
            if r == 9:
                typ, dest = dynamic[a]
                assert typ == 8 and dest in t.fdes and raw(".got", a, 8) == bytes(8)
                assert got.setdefault(a, dest) == dest
            print("edge", hex(g), k, r, hex(a), hex(dest), name)
            if a == table:
                assert r == 2 and ref == (q, d)
            elif size and (g, k) == (0x45a8f80, 63):
                want = b"\x0finvalid length \xc0\x0b, expected \xc0\0"
                assert r == 2 and a == 0x44a7ff
                assert data_ref(obj, sec, k) == raw(".rodata", a, len(want)) == want
                print("literal", hex(a), want)
            elif size and g == caller and k == 538:
                assert r == 2
            elif g == f and k == (245 if size else 280):
                assert r == 2
            elif not size and (g, k) in ((fmt, 13), (fmt, 37), (neg, 25), (zero, 25), (unsigned, 25)):
                if g == fmt:
                    want = struct.pack("<QQ", 1, 0) if k == 13 else b"\x0aNonZeroU64\xc0\x0b for PxPriv\0"
                else:
                    tail = b" for PxPriv"
                    if g == neg:
                        tail += b" converting to intermediate u64"
                    tail += b" when visiting " + (b"u64" if g == unsigned else b"i64")
                    want = b"\x0einvalid value "+bytes([192, len(tail)])+tail+b"\0"
                lit = data_ref(obj, sec, k)
                assert lit[:len(want)] == want == raw(".rodata", a, len(want))
                assert raw(".rodata", a+1, len(want)) != want
                print("literal", hex(a), want)
            elif r == 2 and a not in t.fdes:
                assert g in (f, caller) and location(*ref, a) in ((570, 9), (1434, 17), (1445, 17))
            elif name == "sdallocx":
                assert (r, a, dest) == (9, 0x64df4a0, 0x635de30)
            elif name == "_Unwind_Resume":
                assert (r, a) == (4, 0x63f0a50)
            elif same(*ref, dest):
                check_code(dest, *ref)
            else:
                assert dest in t.fdes
                mismatches[dest] = len(body(dest)), len(ref[0].section(ref[1]))

if size and sys.argv[3] in ("readers", "original-memchr", "no-raw"):
    assert sys.argv[2] == "--compare"
    assert len(code) == {"readers": 29, "original-memchr": 26, "no-raw": 28}[sys.argv[3]]
    expected = {0x3f4ca70: (184, 175)}
    if sys.argv[3] == "readers":
        reader_edges((o, s), (key_obj, key_sec))
        expected[0x3f3c090] = (44, 242)
    else:
        expected[0x5c56b60] = (619, 1069)
        if sys.argv[3] == "original-memchr":
            expected.update({0x3ef1a90: (102, 207), 0x3ef3450: (71, 207)})
    if sys.argv[3] == "readers":
        assert (len(code), len(data), len(locations)) == (47, 16, 13)
        assert all(row[0] == "equal" for row in code.values())
        assert sum(len(body(a)) for a in code) == 13972
        assert sum(row[1] for row in code.values()) == 12820
        assert len(hashes) == 45 and field_types == {(2, -4): 82, (4, -4): 99, (9, -4): 138}
        print("object hashes", len(hashes), "fields", sorted(field_types.items()))
    print("remaining", mismatches)
    assert mismatches == expected
    print("summary", len(code), sum(len(body(a)) for a in code),
          sum(row[1] for row in code.values()), sum(row[2] for row in code.values()),
          Counter(row[0] for row in code.values()), len(data), len(locations))
    for a, v in sorted(locations.items()):
        print("location", hex(a), *v)
    sys.exit()

if size:
    assert len(code) == 26 and all(row[0] == "equal" for row in code.values())
    assert len(got) == 8 and len(data) == 5 and len(locations) == 4
    for a in (0x3753020, 0x4217720):
        frame = t.frame(a)
        print("frame", hex(a), frame["cfa"].hex(), frame["lsda"].hex(), frame["sites"])
    print("code totals", len(code), sum(len(body(a)) for a in code),
          sum(row[1] for row in code.values()), sum(row[2] for row in code.values()))
    assert mismatches == {
        0x3ef1a90: (102, 207), 0x5c56b60: (619, 1069), 0x3ef3450: (71, 207),
        0x3f4ca70: (184, 175),
    }
else:
    assert mismatches == {
        0x3ef1a90: (102, 207), 0x3ef2440: (390, 391), 0x3bd07a0: (192, 258),
        0x5c56b60: (619, 1069), 0x3ef3450: (71, 207), 0x3f38b20: (206, 160),
        0x46f3350: (179, 173), 0x3bd0490: (192, 258),
    }
    assert len(got) == 9 and len(locations) == 3 and len(data) == 5
    assert len(code) == 20 and {a for a, v in code.items() if v[0] != 'equal'} == {0x141e3a0}

# Compare mismatches against prior registered builds.
reg = load()
helpers = set(mismatches) | {0x3f4ca70}
by_address = {w["start"]: w for w in reg["windows"] if w["target"] == "node115"}
for a in sorted(helpers):
    w = by_address[a]
    src = w["source"]
    pool = Path(src["path"]).read_bytes()
    assert sha256(pool).hexdigest() == reg["evidence_sha256"][src["path"]]
    off = src.get("offset", 0)
    buf = pool[off:off+src["length"]]
    assert w["end"] == t.fdes[a]["end"] and len(buf) == len(body(a))
    assert sha256(buf).hexdigest() == src["body_sha256"]
    assert sha256(body(a)).hexdigest() == w["target_body_sha256"]
    fields = w.get("relocations") or []
    if isinstance(fields, dict):
        packed = Path(fields["path"]).read_bytes()
        assert sha256(packed).hexdigest() == reg["evidence_sha256"][fields["path"]]
        rows = json.loads(packed)
        for key in fields["pointer"]:
            rows = rows[key]
        fields = rows
    result = bp.compare(buf, body(a), fields)
    assert result["relocation_qualified"]
    print("prior helper", hex(a), w["id"], len(body(a)), result["raw_equal_bytes"], len(fields))

for a, v in sorted(locations.items()):
    print("location", hex(a), *v)
print("GOT", [(hex(a), hex(d)) for a, d in sorted(got.items())])
print("mismatches", [(hex(k), *v) for k, v in mismatches.items()])
print("unwind", Counter(v[0] for v in code.values()))
print("data", bp.summarize(list(data.values())))
records, blob = [], b""
for f, (o, s), label in windows:
    src = o.section(s)
    rels = [dict(offset=k, width=4, kind=r, addend=add, destination=hex(pc(f, k)), symbol=o.symbol(i))
            for k, (r, i, add) in sorted(o.relocations(s).items())]
    record = dict(start=f, end=f+len(src), fde=t.fdes[f]["fde"], label=label, source_offset=0,
                  target_body_sha256=sha256(body(f)).hexdigest(), source_body_sha256=sha256(src).hexdigest(),
                  symbol=o.section_name(s), object=o.name, section=s, relocations=rels, raw_equal=code[f][1])
    assert bp.compare(src, body(f), rels)["relocation_qualified"]
    records.append(record)
    assert not blob or blob == src
    blob = src
print("windows", sum(w["end"]-w["start"] for w in records), sum(w["raw_equal"] for w in records), sum(len(w["relocations"]) for w in records))
base_dir = Path(__file__).resolve().parent.relative_to(Path.cwd())
doc, binary = base_dir/"records.json", base_dir/"body.bin"
encoded = (json.dumps(dict(target_sha256=u.SHA256, records=records), indent=2)+"\n").encode()
if size:
    doc, binary = base_dir/"size.json", base_dir/"size.bin"
mode = sys.argv[2]
assert mode in ("--record", "--register", "--check", "--compare")
if mode == "--record":
    doc.write_bytes(encoded)
    binary.write_bytes(blob)
    sys.exit()
assert encoded == doc.read_bytes() and blob == binary.read_bytes()
if mode == "--compare":
    sys.exit()
entries = []
for i, row in enumerate(records):
    f = row["start"]
    role, units = ("szi", 16) if size else ("px", 4)
    entries.append(dict(
        id=f"node115-elf-json-{role}-{f:x}", target="node115", component="assets", start=f, end=row["end"], label=f"{row['label']} ({f:#x})",
        source_kind=f"Rust 1.95.0 ThinLTO RE-004 private quantity probe, serde_json 1.0.152, CGU {units}",
        target_body_sha256=row["target_body_sha256"], evidence=str(doc),
        source=dict(path=str(binary), encoding="binary", offset=row["source_offset"], length=row["end"]-f,
                    body_sha256=row["source_body_sha256"]),
        boundary_basis="Complete FDE, direct caller, two invalid types and sequence length sharing an Expected vtable",
        relocations=dict(path=str(doc), pointer=["records", i, "relocations"])))
pins = {str(doc): sha256(encoded).hexdigest(), str(binary): sha256(blob).hexdigest()}
for entry in entries:
    hits = [w for w in reg["windows"] if w["target"] == "node115"
            and w["start"] < entry["end"] and w["end"] > entry["start"]]
    assert hits == [entry] or (not hits and mode == "--register"), hits
if mode == "--register":
    upsert_windows(entries, shard="research/byte-windows/fp-assets.json", evidence=pins)
else:
    assert pins.items() <= reg["evidence_sha256"].items()
