#!/usr/bin/env python3
"""Independent check of registered info-api identity windows against node #115 bytes.

For each window id listed in records.json (or given on the command line with --ids FILE), this script
re-derives from the pinned ELF only:
  1. the target body digest of [start, end);
  2. that [start, end) is exactly one .eh_frame_hdr FDE range;
  3. the source body digest and the byte comparison outside the recorded relocation fields;
  4. that every recorded relocation field is a whole PC-relative operand of a decoded #115 instruction
     (a RIP-relative disp32 or a rel32 branch/call target), that the recorded addend reproduces the
     instruction's own effective address (S = field - A + P equals next_ip + disp, or the branch target),
     and that the relocation kind fits the operand (GOTPCREL -> GOT slot, PLT32 -> call/jmp rel32 to a
     function entry or PLT stub);
  5. where a row records `dest`, that it equals that effective address; where a row records a symbol and
     the GOT slot carries a dynamic symbol, that the names agree.
Static parsing only; the node is never executed. New code, MIT.

Usage: python3 validate.py [--ids FILE] [--write] [--controls]
"""
import bisect, hashlib, json, struct, sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DATA = NODE.read_bytes()
assert hashlib.sha256(DATA).hexdigest() == NODE_SHA, 'not node #115'


def sections():
    shoff = struct.unpack_from('<Q', DATA, 0x28)[0]
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', DATA, 0x3A)
    raw = [struct.unpack_from('<IIQQQQIIQQ', DATA, shoff + i * shentsize) for i in range(shnum)]
    stroff = raw[shstrndx][4]
    out = {}
    for r in raw:
        name = DATA[stroff + r[0]:DATA.index(b'\0', stroff + r[0])].decode()
        out[name] = dict(type=r[1], addr=r[3], off=r[4], size=r[5], link=r[6], entsize=r[9])
    return out


SEC = sections()


def sec_of(va):
    for n, s in SEC.items():
        if s['addr'] and s['addr'] <= va < s['addr'] + s['size']:
            return n
    return None


def read(va, n):
    for s in SEC.values():
        if s['addr'] and s['type'] != 8 and s['addr'] <= va and va + n <= s['addr'] + s['size']:
            o = va - s['addr'] + s['off']
            return DATA[o:o + n]
    raise KeyError(hex(va))


def fde_ranges():
    s = SEC['.eh_frame_hdr']
    o = s['off']
    ver, _, cnt_enc, tab_enc = DATA[o:o + 4]
    assert (ver, cnt_enc, tab_enc) == (1, 0x03, 0x3B)
    cnt = struct.unpack_from('<I', DATA, o + 8)[0]
    out = {}
    for i in range(cnt):
        start_rel, fde_rel = struct.unpack_from('<ii', DATA, o + 12 + 8 * i)
        start, fde = s['addr'] + start_rel, s['addr'] + fde_rel
        fo = fde - SEC['.eh_frame']['addr'] + SEC['.eh_frame']['off']
        pc_begin = fde + 8 + struct.unpack_from('<i', DATA, fo + 8)[0]
        pc_range = struct.unpack_from('<I', DATA, fo + 12)[0]
        assert pc_begin == start, hex(start)
        out[start] = start + pc_range
    return out


FDE = fde_ranges()


def dynamic_slots():
    """GOT slot -> (type, symbol name or None, addend) from .rela.dyn and .rela.plt."""
    dynsym, dynstr = SEC['.dynsym'], SEC['.dynstr']

    def symname(i):
        if i == 0:
            return None
        st_name = struct.unpack_from('<I', DATA, dynsym['off'] + 24 * i)[0]
        o = dynstr['off'] + st_name
        return DATA[o:DATA.index(b'\0', o)].decode()
    out = {}
    for name in ('.rela.dyn', '.rela.plt'):
        s = SEC.get(name)
        if not s:
            continue
        for k in range(s['size'] // 24):
            off, info, add = struct.unpack_from('<QQq', DATA, s['off'] + 24 * k)
            out[off] = (info & 0xffffffff, symname(info >> 32), add)
    return out


SLOTS = dynamic_slots()
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
GOTS = [n for n in SEC if n.startswith('.got')]
PLTS = [n for n in SEC if n.startswith('.plt')]


def operand_fields(start, end):
    """Decode [start, end) linearly; map field offset -> (kind, effective address, instruction text)."""
    body = read(start, end - start)
    fields, pos = {}, start
    for ins in MD.disasm(body, start):
        pos = ins.address + ins.size
        nxt = ins.address + ins.size
        # A RIP-relative displacement is always 32 bits in 64-bit mode. Capstone 5.0.7 reports
        # disp_size 2 for 66-prefixed SSE forms (66 0f 28/5c/74 ..), so only disp_offset is used.
        if ins.disp_offset:
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    fields[ins.address + ins.disp_offset - start] = (
                        'rip', nxt + op.mem.disp, '%s %s' % (ins.mnemonic, ins.op_str), nxt)
        if ins.imm_size == 4 and ins.group(capstone.CS_GRP_BRANCH_RELATIVE):
            tgt = ins.operands[0].imm
            fields[ins.address + ins.imm_offset - start] = ('rel', tgt, '%s %s' % (ins.mnemonic, ins.op_str), nxt)
    return fields, pos == end


def source_bytes(src):
    path = ROOT / src['path']
    enc = src.get('encoding', 'binary')
    if enc == 'binary':
        blob = path.read_bytes()
        o = src.get('offset', 0)
        n = src.get('length')
        return blob, o, n
    raise ValueError('unsupported source encoding %r' % enc)


_json = {}


def record(path, pointer):
    if path not in _json:
        _json[path] = json.loads((ROOT / path).read_text())
    x = _json[path]
    for p in pointer:
        x = x[p]
    return x


def classify(ea):
    sec = sec_of(ea)
    if sec in GOTS:
        slot = SLOTS.get(ea)
        if slot is None:
            return {'class': 'got-without-dynamic-relocation'}
        typ, sym, add = slot
        if typ == 8:
            return {'class': 'got-relative', 'points_to': add,
                    'points_to_function_entry': add in FDE}
        return {'class': 'got-symbol', 'type': typ, 'symbol': sym}
    if sec in PLTS:
        # A PLT stub starts with (endbr64 and) jmp [rip + slot]; report the slot's dynamic symbol.
        for ins in MD.disasm(read(ea, 16), ea):
            if ins.mnemonic == 'jmp' and ins.disp_offset:
                slot = ins.address + ins.size + ins.operands[0].mem.disp
                typ, sym, _ = SLOTS.get(slot, (None, None, None))
                return {'class': 'plt', 'slot': slot, 'symbol': sym}
            if ins.mnemonic not in ('endbr64', 'bnd'):
                break
        return {'class': 'plt', 'symbol': None}
    if sec == '.text':
        return {'class': 'function-entry' if ea in FDE else 'text-inside'}
    return {'class': 'data', 'section': sec}


def check_window(w):
    start, end = w['start'], w['end']
    problems = []
    tgt = read(start, end - start)
    if hashlib.sha256(tgt).hexdigest() != w['target_body_sha256']:
        problems.append('target digest')
    if FDE.get(start) != end:
        problems.append('not one exact FDE (fde end %s)' % (hex(FDE[start]) if start in FDE else None))
    blob, o, n = source_bytes(w['source'])
    n = end - start if n is None else n
    src = blob[o:o + n]
    if hashlib.sha256(src).hexdigest() != w['source'].get('body_sha256'):
        problems.append('source digest')
    if len(src) != len(tgt):
        problems.append('source length %d != %d' % (len(src), len(tgt)))
        return {'id': w['id'], 'ok': False, 'problems': problems}
    rows = record(w['relocations']['path'], w['relocations']['pointer']) if w.get('relocations') else []
    if isinstance(rows, dict):
        rows = [rows]
    fields, complete = operand_fields(start, end)
    if not complete:
        problems.append('linear decode does not end at the FDE end')
    mask, dests = set(), []
    for r in rows:
        off, width = r['offset'], r.get('width', 4)
        kind = r.get('kind', r.get('type'))
        add = r['addend']
        if width != 4 or off + 4 > len(tgt):
            problems.append('field %d width/extent' % off)
            continue
        mask |= set(range(off, off + 4))
        if 'relaxation' in r:
            dests.append({'offset': off, 'kind': kind, 'relaxation': r['relaxation']})
            continue
        f = fields.get(off)
        if f is None:
            problems.append('field +%#x is not a PC-relative operand of a decoded instruction' % off)
            continue
        opkind, ea, text, nxt = f
        value = struct.unpack_from('<i', tgt, off)[0]
        s = value - add + start + off  # relocation symbol value S from S + A - P
        if value != ea - nxt:
            problems.append('field +%#x does not hold the operand displacement' % off)
        if s != ea and (kind == 4 or sec_of(s) != sec_of(ea)):
            problems.append('field +%#x addend %d gives symbol %#x, instruction addresses %#x' % (off, add, s, ea))
        c = classify(ea)
        if s != ea:
            c = dict(c, symbol_value=s, offset_from_symbol=ea - s)
        if kind == 9 and not c['class'].startswith('got-'):
            problems.append('GOTPCREL field +%#x addresses %s' % (off, c['class']))
        if kind == 4 and (opkind != 'rel' or c['class'] not in ('function-entry', 'plt')):
            problems.append('PLT32 field +%#x on %s operand to %s' % (off, opkind, c['class']))
        if 'dest' in r:
            dest = int(r['dest'], 16) if isinstance(r['dest'], str) else r['dest']
            if dest not in (ea, s):
                problems.append('field +%#x recorded dest %#x != %#x' % (off, dest, ea))
        sym = r.get('symbol')
        if sym and c['class'] in ('got-symbol', 'plt') and c.get('symbol'):
            agree = c['symbol'].split('@')[0] == sym.split('@')[0]
            c = dict(c, row_symbol=sym, symbol_agrees=agree)
            if not agree:
                problems.append('field +%#x symbol %s but the slot names %s' % (off, sym, c['symbol']))
        dests.append({'offset': off, 'kind': kind, 'operand': opkind, 'insn': text, 'address': ea, **c})
        if c['class'] == 'got-relative' and sec_of(c['points_to']) == '.text' and not c['points_to_function_entry']:
            problems.append('field +%#x GOT slot points inside a function at %#x' % (off, c['points_to']))
    diff = {i for i in range(len(tgt)) if src[i] != tgt[i]}
    outside = sorted(diff - mask)
    if outside:
        problems.append('%d differing bytes outside relocation fields, first +%#x' % (len(outside), outside[0]))
    unmasked_calls = sorted(off for off, (k, ea, _, _) in fields.items()
                            if off not in {r['offset'] for r in rows} and not (start <= ea < end))
    return {'id': w['id'], 'start': start, 'end': end, 'bytes': end - start,
            'raw_equal': not diff, 'relocation_fields': len(rows), 'differing_bytes_in_fields': len(diff & mask),
            'external_pc_relative_operands_unmasked': len(unmasked_calls),
            'destinations': dests, 'ok': not problems, 'problems': problems}


def main(argv):
    ids_path = HERE / 'records.json'
    if '--ids' in argv:
        ids = json.loads(Path(argv[argv.index('--ids') + 1]).read_text())
    else:
        ids = [r['id'] for r in json.loads(ids_path.read_text())['windows']]
    reg = load_registry(ROOT)
    by_id = {w['id']: w for w in reg['windows']}
    missing = [i for i in ids if i not in by_id]
    results = [check_window(by_id[i]) for i in ids if i in by_id]
    if '--controls' in argv:
        ctl = next(by_id[i] for i in ids if i in by_id and by_id[i].get('relocations')
                   and not any('relaxation' in r for r in record(by_id[i]['relocations']['path'],
                                                                 by_id[i]['relocations']['pointer'])))
        controls(ctl)
    bad = [r for r in results if not r['ok']]
    print('windows %d checked, %d missing from the registry, %d with problems' % (len(results), len(missing), len(bad)))
    for r in bad:
        print('  PROBLEM %s: %s' % (r['id'], '; '.join(r['problems'])))
    tot = sum(r['bytes'] for r in results)
    fields = sum(r['relocation_fields'] for r in results)
    print('bytes %d, raw-equal windows %d, relocation fields %d' % (tot, sum(r['raw_equal'] for r in results), fields))
    classes = {}
    for r in results:
        for d in r['destinations']:
            key = d.get('class', 'relaxed')
            classes[key] = classes.get(key, 0) + 1
    print('destination classes', dict(sorted(classes.items())))
    named = [d for r in results for d in r['destinations'] if 'symbol_agrees' in d]
    print('row symbols compared with GOT/PLT dynamic symbols: %d, all agree: %s'
          % (len(named), all(d['symbol_agrees'] for d in named)))
    rel = [d for r in results for d in r['destinations'] if d.get('class') == 'got-relative']
    print('GOT RELATIVE slots: %d, to function entries %d, to data %d'
          % (len(rel), sum(d['points_to_function_entry'] for d in rel),
             sum(sec_of(d['points_to']) != '.text' for d in rel)))
    unmasked = sum(r['external_pc_relative_operands_unmasked'] for r in results)
    print('external PC-relative operands left unmasked:', unmasked)
    out = {'schema_version': 1, 'target': {'path': 'artifacts/node/115/hl-node', 'sha256': NODE_SHA},
           'missing': missing, 'windows': results}
    if '--write' in argv:
        ids_path.write_text(json.dumps(out, indent=1) + '\n')
    elif '--ids' in argv:
        (ROOT / 'work/info-api-window-recheck.json').write_text(json.dumps(out, indent=1) + '\n')
    else:
        old = json.loads(ids_path.read_text())
        assert old == json.loads(json.dumps(out)), 'records.json differs from the re-derived results'
        print('records.json matches')
    return 1 if bad or missing else 0


def controls(w):
    """Each corruption must be detected."""
    import copy
    global read
    blob, o, n = source_bytes(w['source'])
    rows = record(w['relocations']['path'], w['relocations']['pointer'])
    masked = set()
    for r in rows:
        masked |= set(range(r['offset'], r['offset'] + 4))
    free = next(i for i in range(w['end'] - w['start']) if i not in masked)
    tgt = bytearray(read(w['start'], w['end'] - w['start']))
    # C1: a target byte outside the fields differs from the source
    real_read = read

    def bad_read(va, k):
        if va == w['start']:
            return bytes(tgt[:free]) + bytes([tgt[free] ^ 1]) + bytes(tgt[free + 1:])
        return real_read(va, k)
    read = bad_read
    w1 = dict(w, target_body_sha256=hashlib.sha256(bad_read(w['start'], len(tgt))).hexdigest())
    r1 = check_window(w1)
    read = real_read
    assert not r1['ok'] and any('outside relocation fields' in p for p in r1['problems']), r1['problems']
    # C2: a field shifted by one byte is no longer an operand field
    rows2 = copy.deepcopy(rows)
    rows2[0]['offset'] += 1
    _json['__c2'] = {'rows': rows2}
    r2 = check_window(dict(w, relocations={'path': '__c2', 'pointer': ['rows']}))
    assert not r2['ok'] and any('not a PC-relative operand' in p for p in r2['problems']), r2['problems']
    # C3: a wrong addend no longer reproduces the instruction's address
    rows3 = copy.deepcopy(rows)
    k3 = next((i for i, r in enumerate(rows3) if r.get('kind', r.get('type')) == 4), 0)
    rows3[k3]['addend'] -= 1 if rows3[k3].get('kind', rows3[k3].get('type')) == 4 else 0x40000000
    _json['__c3'] = {'rows': rows3}
    r3 = check_window(dict(w, relocations={'path': '__c3', 'pointer': ['rows']}))
    assert not r3['ok'] and any('addend' in p for p in r3['problems']), r3['problems']
    # C4: a recorded destination off by eight is reported
    rows4 = copy.deepcopy(rows)
    rows4[0]['dest'] = check_window(w)['destinations'][0]['address'] + 8
    _json['__c4'] = {'rows': rows4}
    r4 = check_window(dict(w, relocations={'path': '__c4', 'pointer': ['rows']}))
    assert not r4['ok'] and any('recorded dest' in p for p in r4['problems']), r4['problems']
    print('controls: byte outside fields, shifted field, wrong addend and wrong dest are each rejected')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
