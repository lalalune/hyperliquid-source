"""Static check: rebuilt z_forks/reth-rpc-eth-types EthApiError Display against node #115 0x5bd7df0. No binary execution."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x5bd7df0, 0x5bd84d3
JT_ENTRIES = dict([(0x940e64, 37), (0x940ef8, 5)])
WRITE_SLOT = 0x64df6f0
INNER_SLOTS = dict([(0x64ec258, 0x5bd8880), (0x64ec260, 0x5bd8670)])
BUILDS = ('work/eae-a', 'work/eae-b')
BIN = 'release/eth-api-error-display'


def require(ok, what):
    if not ok:
        raise SystemExit('FAIL: ' + what)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        self.elf = ELFFile(open(path, 'rb'))
        self.segs = [(s['p_vaddr'], s['p_filesz'], s['p_offset']) for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']

    def read(self, va, n):
        for v, size, off in self.segs:
            if v <= va and va + n <= v + size:
                return self.data[off + va - v: off + va - v + n]
        raise KeyError(hex(va))

    def symbols(self):
        tab = self.elf.get_section_by_name('.symtab')
        return {s['st_value']: (s.name, s['st_size']) for s in tab.iter_symbols() if s['st_info']['type'] == 'STT_FUNC' and s['st_value']}

    def text_relocations(self, lo, hi):
        sec = self.elf.get_section_by_name('.rela.text')
        text = self.elf.get_section_by_name('.text')
        base = text['sh_addr']
        rows = []
        for r in sec.iter_relocations():
            va = r['r_offset']
            if lo <= va < hi:
                rows.append(dict(offset=va - lo, kind=r['r_info_type'], addend=r['r_addend']))
        require(base <= lo, 'text base')
        return sorted(rows, key=lambda r: r['offset'])


_RELATIVE = dict()


def node_relative(img, slot):
    """Addend of the R_X86_64_RELATIVE dynamic relocation that fills one GOT slot."""
    if not _RELATIVE:
        for r in img.elf.get_section_by_name('.rela.dyn').iter_relocations():
            if r['r_info_type'] == 8:
                _RELATIVE[r['r_offset']] = r['r_addend']
    return _RELATIVE.get(slot)


def dest(img, va, code, off):
    return va + off + 4 + struct.unpack_from('<i', code, off)[0]


def template(img, va):
    out, i = [], va
    while True:
        b = img.read(i, 1)[0]
        i += 1
        if b == 0:
            return ''.join(out)
        if b == 0xc0:
            out.append('{}')
        elif b < 0x80:
            out.append(img.read(i, b).decode())
            i += b
        else:
            raise SystemExit('FAIL: template byte %#x at %#x' % (b, i - 1))


def classify(img, va, code, off):
    """Role of one rip-relative field, from the instruction bytes around it."""
    t = dest(img, va, code, off)
    if code[off - 1] == 0xe8:
        return ('call', t)
    rex, op, modrm = code[off - 3], code[off - 2], code[off - 1]
    if op == 0xff and modrm == 0x15:
        return ('got-call', None)
    if op == 0xff and modrm == 0x25:
        return ('got-jmp', None)
    require(op == 0x8d and rex in (0x48, 0x4c) and modrm & 0xc7 == 0x05, 'lea at %d' % off)
    reg = ((modrm >> 3) & 7) | (8 if rex & 4 else 0)
    if reg in (0, 1) and code[off + 4:off + 7] == bytes([0x48, 0x63, 0x04]):
        return ('jump-table', t)
    if reg == 2 and code[off + 4] == 0xb9:
        n = struct.unpack_from('<I', code, off + 5)[0]
        return ('literal', img.read(t, n).decode())
    if reg == 2:
        return ('template', template(img, t))
    if reg == 6:
        require(code[off + 4] == 0xba, 'write_str length')
        n = struct.unpack_from('<I', code, off + 5)[0]
        return ('literal', img.read(t, n).decode())
    return ('fmt-fn', t)


def compare(node, build_path):
    require(sha(node.data) == SHA, 'target sha256')
    build = Image(build_path)
    syms = build.symbols()
    va, = [a for a, (n, z) in syms.items() if 'probe..EthApiError' in n and 'Display' in n]
    name, size = syms[va]
    require(size == END - START, 'size %d' % size)
    code, native = build.read(va, size), node.read(START, size)
    fields = build.text_relocations(va, va + size)
    require(len(fields) > 0 and all(f['kind'] in (2, 4, 9) and type(f['addend']) is int for f in fields), 'relocation kinds')
    mask = set()
    for f in fields:
        mask |= set(range(f['offset'], f['offset'] + 4))
    diff = [i for i in range(size) if i not in mask and code[i] != native[i]]
    require(not diff, 'bytes differ outside fields at %s' % diff[:8])
    fnmap, bindings = {}, []
    for f in fields:
        off = f['offset']
        r, n = classify(build, va, code, off), classify(node, START, native, off)
        require(r[0] == n[0], 'role at %d' % off)
        item = dict(offset=off, role=r[0])
        if r[0] == 'got-call':
            require(dest(node, START, native, off) == WRITE_SLOT, 'node fmt::write slot')
            item['target_slot'] = WRITE_SLOT
        elif r[0] == 'got-jmp':
            slot = dest(node, START, native, off)
            require(slot in INNER_SLOTS and node_relative(node, slot) == INNER_SLOTS[slot], 'node inner Display slot')
            item.update(target_slot=slot, slot_target=INNER_SLOTS[slot])
        elif r[0] in ('template', 'literal'):
            require(r[1] == n[1], 'text at %d: %r != %r' % (off, r[1], n[1]))
            item['text'] = n[1]
        elif r[0] == 'jump-table':
            tj, sj = n[1], r[1]
            require(tj in JT_ENTRIES, 'node jump table %x' % tj)
            rel = lambda img, base, fva: [base + struct.unpack('<i', img.read(base + 4 * k, 4))[0] - fva for k in range(JT_ENTRIES[tj])]
            arms_n, arms_r = rel(node, tj, START), rel(build, sj, va)
            require(arms_n == arms_r and all(0 < a < size for a in arms_n), 'jump table arms')
            item.update(target_table=tj, arms=arms_n)
        else:
            sname = syms.get(r[1], ('?', 0))[0]
            require(fnmap.setdefault(n[1], sname) == sname, 'callee mapping not consistent at %d' % off)
            item.update(target=n[1], symbol=sname)
        bindings.append(item)
    require(len(set(fnmap.values())) == len(fnmap), 'callee mapping not one to one')
    flips = 0
    for i in range(size):
        if i in mask:
            continue
        bad = bytearray(native)
        bad[i] ^= 1
        require(any(bad[j] != code[j] for j in range(size) if j not in mask), 'accepted flip')
        flips += 1
    row = dict(start=START, end=END, component='foundation', symbol=name, source_va=va, source_offset=0,
               source_body_sha256=sha(code), target_body_sha256=sha(native), target_hex=native.hex(),
               raw_equal_bytes=sum(a == b for a, b in zip(code, native)), field_bytes=len(mask),
               relocations=fields, bindings=bindings, callees={hex(k): v for k, v in sorted(fnmap.items())},
               rejected_flips=flips)
    return dict(target_sha256=SHA, records=[row]), code


def register(report):
    rel = HERE.relative_to(ROOT).as_posix()
    evidence = rel + '/records.json'
    shard = ROOT / 'research/byte-windows/foundation-eth-api-error-display.json'
    r = report['records'][0]
    win = {'id': 'node115-zforks-eth-api-error-display-%x' % r['start'],
           'label': 'z_forks/reth-rpc-eth-types: thiserror Display for the 37-variant EthApiError (empty transaction data .. Block access list not available; transparent pool, validation and signing errors) (0x%x)' % r['start'],
           'component': 'foundation', 'dependency': 'vendored-crates', 'target': 'node115', 'start': r['start'], 'end': r['end'],
           'target_body_sha256': r['target_body_sha256'],
           'source': {'path': rel + '/rebuilt.bin', 'encoding': 'binary', 'offset': 0, 'body_sha256': r['source_body_sha256']},
           'source_kind': 'clean-room thiserror 2.0.21 rebuild of a private-fork enum (jsonrpsee-types 0.26.2 ErrorObject, alloy-rlp 0.3.17 Error; stand-in BlockId, Address, B256, pool and validation errors)',
           'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
           'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', 0, 'relocations']}}
    shard.write_text(json.dumps({'schema_version': 1, 'windows': [win]}, separators=(',', ':')) + '\n', encoding="utf-8")
    index = ROOT / 'research/byte-windows.json'
    raw = index.read_text(encoding="utf-8")
    value = json.loads(raw)
    name = shard.relative_to(ROOT).as_posix()
    if name not in value['shards']:
        value['shards'] = sorted(value['shards'] + [name])
    for f in ('rebuilt.bin', 'records.json'):
        value['evidence_sha256'][rel + '/' + f] = sha((HERE / f).read_bytes())
    index.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    node = Image(ROOT / 'artifacts/node/115/hl-node')
    print('RE-008 eth-api-error-display node115', SHA)
    for d in BUILDS:
        report, code = compare(node, ROOT / d / BIN)
        enc = (json.dumps(report, indent=1, sort_keys=True) + '\n').encode()
        if args.write and d == BUILDS[0]:
            (HERE / 'records.json').write_bytes(enc)
            (HERE / 'rebuilt.bin').write_bytes(code)
        require((HERE / 'records.json').read_bytes() == enc, d + ' records.json differs')
        require((HERE / 'rebuilt.bin').read_bytes() == code, d + ' rebuilt.bin differs')
        r = report['records'][0]
        print(d, 'size', len(code), 'fields', len(r['relocations']), 'field bytes', r['field_bytes'],
              'raw equal', r['raw_equal_bytes'], 'equal outside fields', len(code) - r['field_bytes'],
              'rejected flips', r['rejected_flips'])
    if args.register:
        register(report)
    print('OK')
