"""Static, repo-root replay of the two oracle conversion unwind paths."""
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM
from capstone.x86 import X86_REG_RIP
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Run without -O")

sha = lambda data: hashlib.sha256(data).hexdigest()
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(node.read_bytes()) == digest
print("node115", digest)
vendor = Path("src/node-runtime/vendor/num-traits-0.2.19")
for name, expected in [
    ("Cargo.toml", "dd701a0da6cce7e6e047cc944b2330f3c5e48cd64329e10942ea7d9299d435be"),
    ("src/cast.rs", "d2c9337163c3d594a701bfce21aec56571625fa0117f970f14fd82dcc4504bf6"),
]:
    assert sha((vendor / name).read_bytes()) == expected
    print("local num-traits", name, expected)

stream = node.open("rb")
elf = ELFFile(stream)
assert elf['e_machine'] == "EM_X86_64" and elf.little_endian
dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(section, va, size):
    sec = elf.get_section_by_name(section)
    offset = va - sec['sh_addr']
    assert 0 <= offset <= sec['sh_size'] - size
    stream.seek(sec['sh_offset'] + offset)
    return stream.read(size)


def dest(ins):
    op = ins.operands[0]
    if op.type == CS_OP_IMM:
        return op.imm
    assert op.type == CS_OP_MEM and op.mem.base == X86_REG_RIP and not op.mem.index
    return ins.address + ins.size + op.mem.disp


def load(path):
    return json.loads(Path(path).read_bytes())


windows = {w['start']: w for shard in ('fp-risk', 'dep-vendored-crates-01')
           for w in load('research/byte-windows/' + shard + '.json')['windows']}


def compare(va, body):
    w = windows[va]
    s = w['source']
    assert w['target'] == 'node115' and w['end'] == va + len(body)
    raw = Path(s['path']).read_bytes()
    if s['encoding'] == 'hex':
        raw = bytes.fromhex(raw.decode('ascii'))
    else:
        assert s['encoding'] == 'binary'
    src = raw[s['offset']:s['offset'] + s['length']]
    assert len(src) == len(body) and sha(src) == s['body_sha256']
    assert sha(body) == w['target_body_sha256']
    rebuilt = bytearray(src)
    fields = set()
    if w['relocations']:
        ref = w['relocations']
        key, idx, field = ref['pointer']
        record = load(ref['path'])[key][idx]
        rels = record[field]
        assert len(rels) == len(record['linked_operands'])
        for r, target in zip(rels, record['linked_operands']):
            off = r['offset']
            assert r['width'] == 4 and r['kind'] in (2, 4, 9)
            # linked_operands already includes the symbol-relative data offset.
            assert r['addend'] == ({403: 0, 414: 8}.get(off, -4) if va == inline else -4)
            struct.pack_into('<i', rebuilt, off, int(target, 16) - (va + off + 4))
            fields.update(range(off, off + 4))
        assert len(fields) == 4 * len(rels)
    diff = {i for i, (a, b) in enumerate(zip(src, body)) if a != b}
    assert diff <= fields and rebuilt == body
    print(f"{va:#x} source={sha(src)} target={sha(body)} raw_equal={len(body)-len(diff)}/{len(body)}"
          f" fields={len(fields)//4} residual=0")


def table(data):
    # Omitted LPStart and type table, ULEB128 call-site fields.
    assert data[:3] == b'\xff\xff\x01'
    pos = 3

    def uleb():
        nonlocal pos
        n = 0
        for shift in range(0, 35, 7):
            b = data[pos]
            pos += 1
            n |= (b & 127) << shift
            if b < 128:
                return n
        raise ValueError("oversize ULEB")

    size = uleb()
    end = pos + size
    rows = []
    while pos < end:
        start, length, pad, action = (uleb() for _ in range(4))
        assert action == 0 and length and (not rows or rows[-1][1] <= start)
        rows.append((start, start + length, pad))
    assert pos == end == len(data)
    return rows


def lookup(rows, call, base):
    ip = call.address + call.size - 1 - base
    row, = [r for r in rows if r[0] <= ip < r[1]]
    assert row[0] <= call.address - base
    return row


def check_frame(base, fde_va, sites, expected, saved, lsda=None):
    fde = frames._parse_entry_at(fde_va - eh.address)
    assert fde['initial_location'] == base and fde.lsda_pointer == lsda
    body = read('.text', base, fde['address_range'])
    compare(base, body)
    code = {i.address - base: i for i in md.disasm(body, base)}
    assert sum(i.size for i in code.values()) == len(body)
    # Independently compute the frame from pushes and stack reservation.
    size = 8
    regs = {16: -8}
    for ins in code.values():
        if ins.mnemonic == 'push':
            size += 8
            regs[{'rbx': 3, 'rbp': 6, 'r12': 12, 'r13': 13, 'r14': 14, 'r15': 15}[ins.op_str]] = -size
        else:
            assert ins.mnemonic == 'sub' and ins.op_str.startswith('rsp, ')
            size += ins.operands[1].imm
            break
    assert size == expected and len(regs) == saved + 1
    rows = fde.get_decoded().table
    for off, target in sites.items():
        call = code[off]
        assert call.mnemonic == 'call' and dest(call) == target
        pc = call.address + call.size - 1
        row = [r for r in rows if r['pc'] <= pc][-1]
        assert (row['cfa'].reg, row['cfa'].offset) == (7, size)
        for reg, slot in regs.items():
            assert (row[reg].type, row[reg].arg) == ('OFFSET', slot)
    print(f" FDE={fde_va:#x} CFA=rsp+{size} saved={saved} RA=CFA-8",
          ' '.join(f"{base+o:#x}->{t:#x}" for o, t in sites.items()))
    return code


slot, wrapper, worker, inline = 0x64ebfd8, 0x5c44de0, 0x5c43c60, 0x57d68c0
dyn = elf.get_section_by_name('.rela.dyn').data()
links = [(a, k, v) for a, k, v in struct.iter_unpack('<QQq', dyn) if a in (slot, 0x64df4a0)]
assert sorted(links) == [(0x64df4a0, 8, 0x635de30), (slot, 8, wrapper)]
plt = next(md.disasm(read('.plt', 0x63f0a50, 6), 0x63f0a50))
assert plt.mnemonic == 'jmp' and dest(plt) == 0x64ee178
rel, = [r for r in elf.get_section_by_name('.rela.plt').iter_relocations()
        if r['r_offset'] == dest(plt)]
assert rel['r_info_type'] == 7
assert elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == '_Unwind_Resume'
print("RELATIVE 0x64ebfd8->0x5c44de0 0x64df4a0->0x635de30 PLT 0x63f0a50->0x64ee178->_Unwind_Resume")
check_frame(worker, 0xfde080, {0x58d: 0x64df848, 0x59a: 0x64df520, 0x5a7: 0x64df520}, 80, 6)
check_frame(wrapper, 0xfde1e0, {0xb0: worker}, 32, 1)
check_frame(inline, 0xf940b8, {0x157: worker}, 336, 2)

for base, fde, lsda in [(0x5b73430, 0x13bfad4, 0x3f7c54), (0x5b99870, 0x13c3fd4, 0x3fa21c)]:
    code = check_frame(base, fde, {126: inline, 214: 0x64df480, 540: slot,
                                  1024: 0x64df4a0, 1033: 0x63f0a50}, 464, 6, lsda)
    data = read('.gcc_except_table', lsda, 43)
    rows = table(data)
    assert lookup(rows, code[126], base) == lookup(rows, code[214], base) == (0, 535, 0)
    def check_loop(entries):
        if lookup(entries, code[540], base) != (535, 586, 994):
            raise ValueError("wrong conversion cleanup")

    check_loop(rows)
    # At the common pad, save the exception, then test capacity before freeing.
    assert [(code[o].mnemonic, code[o].op_str) for o in
            (996, 999, 1004, 1009, 1014, 1018, 1022, 1030)] == [
        ('mov', 'rbx, rax'), ('mov', 'rax, qword ptr [rsp + 0x10]'),
        ('test', 'rax, rax'), ('mov', 'rdi, qword ptr [rsp + 0x18]'),
        ('shl', 'rax, 3'), ('lea', 'rsi, [rax + rax*2]'),
        ('xor', 'edx, edx'), ('mov', 'rdi, rbx')]

    assert code[994].mnemonic == 'jmp' and dest(code[994]) == base + 996
    assert code[1007].mnemonic == 'je' and dest(code[1007]) == base + 1030
    print(f" LSDA={lsda:#x} {data.hex()} first=[0,535) no-pad loop=[535,586)"
          f" cleanup={base+994:#x}->{base+996:#x} resume={base+1033:#x}")
    # Move both contiguous boundaries to the instruction after from_f64.
    bad = bytearray(data)
    assert bad[5:11] == bytes.fromhex('970400009704') and bad[11] == 51
    bad[5] = bad[9] = 0xa2
    bad[11] -= 11
    altered = table(bad)
    assert altered[2:] == rows[2:] and lookup(altered, code[540], base) == (0, 546, 0)
    try:
        check_loop(altered)
    except ValueError:
        print(" control boundary=546 rejected: loop return-PC-1 loses cleanup")
    else:
        raise AssertionError("accepted changed LSDA")
