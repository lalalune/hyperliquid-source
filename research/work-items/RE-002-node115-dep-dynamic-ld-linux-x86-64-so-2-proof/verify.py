"""Offline RE-002. Run from repository root with assertions enabled."""
import json
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack, unpack_from, iter_unpack
from subprocess import check_output
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(raw).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
node = ELFFile(BytesIO(raw))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
loader = "ld-linux-x86-64.so.2"
tls = ["_ZSt15__once_callable", "_ZSt11__once_call"]
resume, fail = "_Unwind_Resume", "__stack_chk_fail"
hot, cold = 0x5f31250, 0x5f31204


def read(elf, va, n):
    offset, = elf.address_offsets(va, n)
    elf.stream.seek(offset)
    return elf.stream.read(n)


def code(elf, va, n):
    ins = list(md.disasm(read(elf, va, n), va))
    assert sum(i.size for i in ins) == n
    return ins


def rip(i):
    return i.address + i.size + i.disp


def bindings(elf, label):
    sec = elf.get_section_by_name
    assert loader in [t.needed for t in sec('.dynamic').iter_tags('DT_NEEDED')]
    versions = {a['vna_other']: (v.name, a.name)
                for v, aux in sec('.gnu.version_r').iter_versions() for a in aux}
    syms = sec('.dynsym')
    ver = sec('.gnu.version')
    imports = [(j, s.name, versions[idx][1]) for j, s in enumerate(syms.iter_symbols())
               if (idx := ver.get_symbol(j)['ndx']) in versions and versions[idx][0] == loader]
    assert len(imports) == 1 and imports[0][1:] == ('__tls_get_addr', 'GLIBC_2.3')
    assert syms.get_symbol(imports[0][0])['st_shndx'] == 'SHN_UNDEF'
    for j, symbol in enumerate(syms.iter_symbols()):
        if symbol.name in tls + ['__once_proxy']:
            assert versions[ver.get_symbol(j)['ndx']] == ('libstdc++.so.6', 'GLIBCXX_3.4.11')
    slots = {}
    for name in ('.rela.dyn', '.rela.plt'):
        for at, info, addend in iter_unpack('<QQq', sec(name).data()):
            j = info >> 32
            assert j != imports[0][0]
            if j:
                slots[at] = (info & 0xffffffff, syms.get_symbol(j).name, addend)
    print(label, loader, imports, "resolver relocations=0",
          [(hex(k), v) for k, v in slots.items() if v[0] == 18])
    return slots


def calls(elf, ins, slots):
    result = []
    for i in ins:
        if i.mnemonic == 'call':
            dest = i.operands[0].imm
            offset = 4 if read(elf, dest, 4) == bytes.fromhex('f30f1efa') else 0
            j, = code(elf, dest + offset, 6)
            assert j.mnemonic == 'jmp' and j.op_str.startswith('qword ptr [rip')
            kind, name, add = slots[rip(j)]
            assert (kind, add) == (7, 0)
            result.append((i, name))
            print(hex(i.address), "via", hex(dest), hex(rip(j)), name)
    return result


def check_tls(ins, slots, expected):
    uses = []
    for prev, insn in zip(ins, ins[1:]):
        if insn.mnemonic == 'add' and insn.op_str.startswith('rax, qword ptr [rip'):
            assert (prev.mnemonic, prev.op_str) == ('mov', 'rax, qword ptr fs:[0]')
            kind, name, add = slots[rip(insn)]
            assert (kind, add) == (18, 0)
            uses.append(name)
    assert uses == expected


def differences(a, b):
    assert len(a) == len(b)
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def compile_probe(tmp):
    def run(*args, **kw):
        return check_output(args, cwd=tmp, **kw).decode().strip()

    lld = Path(run('rustc', '+1.95.0', '--print', 'sysroot')) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
    print(run('g++', '--version').splitlines()[0], run(lld, '-flavor', 'gnu', '--version').split(' (')[0])
    print("mutex", sha256(Path('/usr/include/c++/13/mutex').read_bytes()).hexdigest())
    run('g++', '-O3', '-fPIC', '-ffunction-sections', '-c', HERE / 'probe.cc')
    run('g++', '-x', 'c++', '-c', '-o', 'defs.o', '-',
        input=b'extern "C" void _ZN5Range8populateEv() {}')
    obj_stub = ELFFile(BytesIO((Path(tmp) / 'defs.o').read_bytes())).get_section_by_name('.text').data()
    entry = '_ZN5Range8containsEmm'
    run(lld, '-flavor', 'gnu', '-pie', '-e', entry, 'probe.o', 'defs.o',
        '-L/usr/lib/x86_64-linux-gnu', '-l:libstdc++.so.6', '-l:libgcc_s.so.1',
        '-l:libc.so.6', '-l:' + loader, '-o', 'probe')
    obj, linked = [ELFFile(BytesIO((Path(tmp) / f).read_bytes())) for f in ('probe.o', 'probe')]
    sec = obj.get_section_by_name
    text = '.text.unlikely.' + entry
    orig = sec(text).data()
    rels = [(r['r_offset'], r['r_info_type'], sec('.symtab').get_symbol(r['r_info_sym']).name,
             r['r_addend']) for r in sec('.rela' + text).iter_relocations()]
    assert rels == [(4, 19, tls[0], -4), (12, 4, '__tls_get_addr', -4),
                    (25, 19, tls[1], -4), (33, 4, '__tls_get_addr', -4),
                    (62, 4, resume, -4), (67, 4, fail, -4)]
    print("cold ET_REL", orig.hex(), rels)
    sym, = linked.get_section_by_name('.symtab').get_symbol_by_name(entry + '.cold')
    va = sym['st_value']
    assert sym['st_size'] == len(orig) == 71
    pie = read(linked, va, 71)
    print("cold PIE", hex(va), pie.hex())
    slots = bindings(linked, "probe")
    ins = code(linked, va, 71)
    check_tls(ins, slots, tls)
    assert [n for _, n in calls(linked, ins, slots)] == [resume, fail]
    target = read(node, cold, 71)
    diff = differences(pie, target)
    assert set(diff) <= {k for r in rels if r[1] == 4 for k in range(r[0], r[0]+4)}
    print("cold differences ET_REL", differences(orig, target), "PIE", diff)
    main = '.text.' + entry
    helper, = [x.name for x in obj.iter_sections() if x.name.startswith('.text._ZZ')]
    for name in (helper, main):
        fields = []
        for r in sec('.rela' + name).iter_relocations():
            symbol = sec('.symtab').get_symbol(r['r_info_sym'])
            dest = symbol.name or obj.get_section(symbol['st_shndx']).name
            fields.append((r['r_offset'], r['r_info_type'], dest, r['r_addend']))
        print(name, sec(name).data().hex(), fields)
    sym, = linked.get_section_by_name('.symtab').get_symbol_by_name(entry)
    start = sym['st_value']
    assert sym['st_size'] == 302
    body = read(linked, start, 302)
    print("hot PIE", hex(start), body.hex())
    hi = code(linked, start, 302)
    check_tls(hi, slots, tls * 2)
    assert [n for _, n in calls(linked, hi, slots)] == ['pthread_once', '_ZSt20__throw_system_errori', fail]
    assert hi[-1].operands[0].imm == va
    call = next(k for k, i in enumerate(hi) if i.mnemonic == 'call')
    assert slots[rip(hi[call-3])] == (6, '__once_proxy', 0)
    callback_sym, = linked.get_section_by_name('.symtab').get_symbol_by_name(helper[6:])
    assert rip(hi[call-4]) == callback_sym['st_value']
    print("probe callback", hex(callback_sym['st_value']), callback_sym['st_size'],
          "populate link stub", obj_stub.hex())
    target = read(node, hot, 302)
    delta = differences(body, target)
    print("hot differences ET_REL", differences(sec(main).data(), target), "PIE", delta)
    assert set(delta) <= {k for off, kind, _, _ in fields if kind != 19 for k in range(off, off+4)}
    eh = sec('.eh_frame').data()
    rel = [(r['r_offset'], r['r_info_type'], obj.get_section(sec('.symtab').get_symbol(
               r['r_info_sym'])['st_shndx']).name, r['r_addend'])
           for r in sec('.rela.eh_frame').iter_relocations()]
    ls = '.gcc_except_table.' + entry
    assert rel[-4:] == [(88, 2, main, 0), (97, 2, ls, 0), (144, 2, text, 0), (153, 2, ls, 10)]
    frame = eh[80:]
    table = sec(ls).data()
    print("object FDEs", frame.hex(), "PC32 text/LSDA", rel[-4:], "LSDA", table.hex())
    assert len(frame) == 88 and len(table) == 18
    return frame, table


with TemporaryDirectory(dir='work') as tmp:
    probe_frame, probe_table = compile_probe(tmp)
slots = bindings(node, "node")
assert node.get_section_by_name('.interp').data() == b'/lib64/ld-linux-x86-64.so.2\0'
registry = json.loads(Path('research/byte-windows/dep-native-libraries-02.json').read_text())
callback = 0x5f2eb90
for pc in (callback, hot, cold):
    row, = [r for r in registry['windows'] if r['start'] == pc]
    source = row['source']
    data = Path(source['path']).read_bytes()
    buf = data[source['offset']:source['offset'] + source['length']]
    assert sha256(buf).hexdigest() == row['target_body_sha256']
    assert buf == read(node, pc, row['end'] - pc)
    print(row['id'], hex(pc), len(buf), "registered differences 0")
h = code(node, hot, 302)
c = code(node, cold, 71)
check_tls(h, slots, tls * 2)
check_tls(c, slots, tls)
hc, cc = calls(node, h, slots), calls(node, c, slots)
assert [n for _, n in hc] == ['pthread_once', '_ZSt20__throw_system_errori', fail]
assert [n for _, n in cc] == [resume, fail]
once, throw, guard = (i for i, _ in hc)
assert rip(h[h.index(once)-4]) == callback
assert slots[rip(h[h.index(once)-3])] == (6, '__once_proxy', 0)
branch = h[h.index(once)+2]
assert branch.mnemonic == 'jne' and branch.operands[0].imm == h[h.index(throw)-4].address
pad, save, jump = h[-3:]
assert pad.mnemonic == 'endbr64' and (save.mnemonic, save.op_str) == ('mov', 'rbx, rax')
assert jump.mnemonic == 'jmp' and jump.operands[0].imm == cold
assert [(i.mnemonic, i.op_str) for i in c if i.mnemonic in ('xor', 'mov') and
        i.op_str != 'rax, qword ptr fs:[0]'] == [
    ('xor', 'edx, edx'), ('mov', 'qword ptr [rax], rdx'),
    ('xor', 'ecx, ecx'), ('mov', 'qword ptr [rax], rcx'),
    ('mov', 'rax, qword ptr [rsp + 0x18]'), ('mov', 'rdi, rbx')]
assert c[-4].mnemonic == 'jne' and c[-4].operands[0].imm == cc[1][0].address


def uleb(x):
    assert x >= 0
    return bytes([x]) if x < 128 else bytes([128 | (x & 127)]) + uleb(x >> 7)


def lsda(base, first, last, landing=0):
    row = (uleb(first.address - base) + uleb(last.address + last.size - first.address)
           + uleb(landing - base if landing else 0) + uleb(0))
    return b'\xff\xff\x01' + uleb(len(row)) + row


ht = lsda(hot, once, throw, pad.address)
ct = lsda(cold, cc[0][0], cc[0][0])
assert ht + ct == probe_table
print("protected", hex(once.address), hex(throw.address + throw.size),
      "cleanup", hex(pad.address), "->", hex(cold))

# Recover the saved register rules from pushes, before the first call.
regs = {'r12': 12, 'rbp': 6, 'rbx': 3}
pos, depth = hot, 8
rules, saves = bytearray(), []


def advance(end):
    global pos
    delta = end - pos
    assert 0 < delta < 256
    rules.extend([64 + delta] if delta < 64 else [2, delta])
    pos = end


for i in h:
    if i.mnemonic == 'ret':
        advance(i.address + i.size)
        rules.append(11)  # restore_state for error block
        break
    push = i.mnemonic == 'push'
    pop = i.mnemonic == 'pop'
    alloc = i.mnemonic in ('add', 'sub') and i.op_str.startswith('rsp,')
    if not (push or pop or alloc):
        continue
    advance(i.address + i.size)
    if alloc and i.mnemonic == 'add':
        rules.append(10)  # remember_state
    depth += (8 if push else -8) if not alloc else i.operands[1].imm * (1 if i.mnemonic == 'sub' else -1)
    rules.extend([14, depth])
    if push:
        saves.append(bytes([128 + regs[i.op_str], depth // 8]))
        rules.extend(saves[-1])
    if alloc and i.mnemonic == 'sub':
        cold_rules = bytes([14, depth]) + b''.join(reversed(saves))
assert depth == 8 and pos == branch.operands[0].imm

# Locate the gap using unrelated .eh_frame_hdr entries only.
hdr = node.get_section_by_name('.eh_frame_hdr')
base = hdr['sh_addr']
assert hdr.data()[:4] == bytes.fromhex('011b033b')
index = {base + a: base + b for a, b in iter_unpack('<ii', hdr.data()[12:])}


def peer(pc):
    f = index[pc]
    length, back, start, size, aug, table = unpack_from('<IIiIBi', raw, f)
    assert read(node, f, length+4) == raw[f:f+length+4]
    assert f + 8 + start == pc and aug == 4
    return f + length + 4, f + 4 - back, f + 17 + table


fa, cie, prior = peer(0x5f28f36)
_, cie2, limit = peer(0x5f32e90)
assert cie == cie2 and raw[cie+8:cie+14] == b'\x01zPLR\0'
assert raw[cie+18] == 0x9b and raw[cie+23:cie+25] == b'\x1b\x1b'
personality = cie + 19 + unpack_from('<i', raw, cie+19)[0]
assert slots[personality] == (1, '__gxx_personality_v0', 0)
assert raw[prior:prior+3] == b'\xff\xff\x01' and raw[prior+3] < 128
ta = prior + 4 + raw[prior+3]
print("peer gap", hex(fa), hex(index[0x5f32e90]), hex(ta), hex(limit),
      "CIE", hex(cie), "personality", hex(personality))


def frame(f, pc, ins, table, program):
    size = ins[-1].address + ins[-1].size - pc
    body = pack('<IiiBi', f+4-cie, pc-(f+8), size, 4, table-(f+17)) + program
    body += bytes(-len(body) % 4)
    return pack('<I', len(body)) + body


hf = frame(fa, hot, h, ta, rules)
cf = frame(fa+len(hf), cold, c, ta+len(ht), cold_rules)
assert fa + len(hf+cf) == index[0x5f32e90] and ta + len(ht+ct) == limit
assert (fa, fa+len(hf)) == (index[hot], index[cold])
# Independently serialize GCC records with the peer CIE and PC32 destinations.
placed = bytearray()
for off, record, pc, ls_offset in [(0, hf, hot, 0), (len(hf), cf, cold, len(ht))]:
    original = probe_frame[off:off+len(record)]
    loc = fa + off
    placed.extend(original[:4] + pack('<Ii', loc+4-cie, pc-(loc+8)) + original[12:17]
                  + pack('<i', ta+ls_offset-(loc+17)) + original[21:])
    delta = differences(original, record)
    print("object FDE differences", hex(fa+off), delta)
    assert set(delta) <= set(range(4, 12)) | set(range(17, 21))
    assert original[4:8] == pack('<I', 80+off+4-48)


def verify_records(frames, tables):
    if frames != hf + cf:
        raise ValueError("FDE mismatch")
    if tables != ht + ct:
        raise ValueError("LSDA mismatch")


frames = raw[fa:index[0x5f32e90]]
tables = raw[ta:limit]
verify_records(placed, probe_table)
verify_records(frames, tables)
for name, va, candidate in [('frames', fa, hf+cf), ('tables', ta, probe_table)]:
    assert read(node, va, len(candidate)) == candidate
    print(name, hex(va), len(candidate), sha256(candidate).hexdigest())
print("FDE", hf.hex(), cf.hex(), "LSDA", ht.hex(), ct.hex())
print("exact unmasked", len(frames), "FDE bytes +", len(tables), "LSDA bytes")
for name, data, off in [('landing-pad', tables, len(ht)-3), ('cold-CFA', frames, len(hf)+22)]:
    bad = bytearray(data)
    bad[off] ^= 1
    try:
        verify_records(frames, bad) if data is tables else verify_records(bad, tables)
    except ValueError as e:
        print("rejected", name, hex((ta if data is tables else fa)+off), e)
    else:
        raise AssertionError(name)
