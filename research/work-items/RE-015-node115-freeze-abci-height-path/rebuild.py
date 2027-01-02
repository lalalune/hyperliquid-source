"""RE-015: rebuild node #115 FDE 0x5620340 (123 B) from lib.rs; compare the object bytes under their ET_REL relocations.

Static analysis only: reads artifacts/node/115/hl-node, never executes it.
The credited source is object.bin, the function bytes exactly as rustc emitted them in lib.o, with the object's
own relocation records as the mask (records.json object_relocations). Placing each relocation at its identified #115
destination is only a destination-binding check; those placed bytes are not written to any credited file.
Usage: rebuild.py            (writes records.json and object.bin)
       rebuild.py --check    (recomputes and compares with the committed files)
"""
from __future__ import annotations

import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
import fde_extents  

TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FN_VA, FN_END = 0x5620340, 0x56203BB
SYMBOL = '23freeze_abci_height_path17h'
GOT = {
    'STATIC_CONFIG': (0x64E0918, None, None),
    'format_inner': (0x64DF6E8, 0x141E3A0, 'format_inner'),
    '4Once4call': (0x64DF9F0, 0x5C87D50, '4Once4call'),
}
STATIC_CONFIG, STATIC_CONFIG_INIT = 0x64F06C0, 0x17785F0
STRING_DISPLAY = 0x543C610
TEMPLATE = 0x445085
VTABLE = 0x64AA700
LOCATION = 0x64AA6C0
PCREL_TYPES = {2: 'R_X86_64_PC32', 4: 'R_X86_64_PLT32', 9: 'R_X86_64_GOTPCREL', 41: 'R_X86_64_GOTPCRELX', 42: 'R_X86_64_REX_GOTPCRELX'}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise SystemExit('FAIL: ' + msg)


class Node:
    def __init__(self, data: bytes):
        self.data = data
        self.secs = fde_extents.sections(data)
        text = next(s for s in self.secs if s['name'] == '.text')
        _c, fdes = fde_extents.eh_frame_records(data, self.secs)
        lo, hi = text['address'], text['address'] + text['size']
        self.fdes = {f['start']: f['end'] for f in fdes if lo <= f['start'] < hi}
        rela = next(s for s in self.secs if s['name'] == '.rela.dyn')
        self.relative = {}
        for o in range(rela['offset'], rela['offset'] + rela['size'], 24):
            r_off, r_info, r_add = struct.unpack_from('<QQq', data, o)
            if r_info & 0xFFFFFFFF == 8:
                self.relative[r_off] = r_add

    def read(self, va: int, n: int) -> bytes:
        for s in self.secs:
            if s['type'] != 8 and s['address'] and s['address'] <= va and va + n <= s['address'] + s['size']:
                o = va - s['address'] + s['offset']
                return self.data[o:o + n]
        raise KeyError(hex(va))


def compile_obj(src: str, td: Path) -> bytes:
    (td / 'lib.rs').write_text(src)
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=rlib',
                    '--crate-name=node115_freeze_abci_height_path', '-C', 'opt-level=3',
                    '-C', 'overflow-checks=yes', '--emit=obj', '-o', str(td / 'lib.o'), str(td / 'lib.rs')], check=True)
    return (td / 'lib.o').read_bytes()


class Obj:
    def __init__(self, raw: bytes):
        self.elf = ELFFile(io.BytesIO(raw))
        self.symtab = self.elf.get_section_by_name('.symtab')

    def func(self, needle: str):
        for s in self.symtab.iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and needle in s.name:
                return s
        raise KeyError(needle)

    def relocs(self, sec_idx: int) -> list:
        out = []
        for rs in self.elf.iter_sections():
            if isinstance(rs, RelocationSection) and rs['sh_info'] == sec_idx:
                for r in rs.iter_relocations():
                    sym = self.symtab.get_symbol(r['r_info_sym'])
                    is_sec = sym['st_info']['type'] == 'STT_SECTION'
                    name = self.elf.get_section(sym['st_shndx']).name if is_sec else sym.name
                    out.append({'offset': r['r_offset'], 'type': r['r_info_type'], 'addend': r['r_addend'], 'sym': sym, 'name': name})
        return sorted(out, key=lambda r: r['offset'])


def place(code: bytes, relocs: list, va: int, resolve) -> tuple[bytes, list]:
    out = bytearray(code)
    placed = []
    for r in relocs:
        require(r['type'] in PCREL_TYPES, 'unexpected relocation type %d' % r['type'])
        target, kind = resolve(r)
        struct.pack_into('<i', out, r['offset'], target + r['addend'] - (va + r['offset']))
        placed.append({'offset': r['offset'], 'type': PCREL_TYPES[r['type']], 'symbol': r['name'],
                       'node_referenced_address': hex(target + r['addend'] + 4), 'kind': kind})
    return bytes(out), placed


def got_resolve(r):
    for key, (slot, _tgt, _lab) in GOT.items():
        if key in r['name']:
            require(r['type'] in (9, 41, 42), r['name'] + ' expected GOTPCREL')
            return slot - r['addend'] - 4, 'got:' + key
    return None


def build(src: str):
    with tempfile.TemporaryDirectory() as td:
        obj = Obj(compile_obj(src, Path(td)))
    fsym = obj.func(SYMBOL)
    sec = obj.elf.get_section(fsym['st_shndx']).data()
    code = sec[fsym['st_value']:fsym['st_value'] + fsym['st_size']]

    def resolve(r):
        g = got_resolve(r)
        if g:
            return g
        s = obj.elf.get_section(r['sym']['st_shndx'])
        if s.name.startswith('.text') and 'Display3fmt' in s.name:
            return STRING_DISPLAY - r['addend'] - 4, 'String-Display-fmt'
        if s.name.startswith('.rodata'):
            return TEMPLATE - r['addend'] - 4, 'fmt-template'
        if s.name.startswith('.data.rel.ro') and s['sh_size'] == 40:
            return VTABLE - r['addend'] - 4, 'force-vtable'
        if s.name.startswith('.data.rel.ro') and s['sh_size'] == 24:
            return LOCATION - r['addend'] - 4, 'once-location'
        raise SystemExit('FAIL: unclassified relocation ' + r['name'])

    rels = obj.relocs(fsym['st_shndx'])
    linked, placed = place(code, rels, FN_VA, resolve)
    objrel = [{'offset': r['offset'], 'width': 4, 'kind': r['type'], 'addend': r['addend'], 'symbol': r['name']} for r in rels]
    return obj, linked, placed, code, objrel


def obj_targets(obj: Obj) -> dict:
    fsym = obj.func(SYMBOL)
    out = {}
    for r in obj.relocs(fsym['st_shndx']):
        if got_resolve(r):
            continue
        idx = r['sym']['st_shndx']
        out[obj.elf.get_section(idx).name] = (idx, r['sym']['st_value'] + r['addend'] + 4)
    return out


def check_got(node: Node, reg: dict) -> dict:
    c = {}
    for key, (slot, tgt, lab) in GOT.items():
        got_to = node.relative.get(slot)
        if tgt is None:
            require(got_to == STATIC_CONFIG, 'GOT STATIC_CONFIG')
            init = [hex(k) for k, v in node.relative.items() if STATIC_CONFIG <= k < STATIC_CONFIG + 0x58 and v == STATIC_CONFIG_INIT]
            require(len(init) == 1, 'STATIC_CONFIG init pointer')
            c[key] = {'slot': hex(slot), 'points_to': hex(got_to), 'cell_init_pointer_at': init[0], 'init_fn': hex(STATIC_CONFIG_INIT)}
        else:
            require(got_to == tgt, 'GOT ' + key)
            hit = reg.get(tgt)
            require(hit is not None and lab in hit['label'], 'registered window for ' + key)
            c[key] = {'slot': hex(slot), 'points_to': hex(tgt), 'registered_window': hit['id'], 'registered_label': hit['label']}
    return c


def check_display(obj: Obj, node: Node, reg: dict, sec_idx: int) -> dict:
    dcode = obj.elf.get_section(sec_idx).data()
    require(node.fdes.get(STRING_DISPLAY) == STRING_DISPLAY + 20, 'String Display FDE extent')
    nbody = node.read(STRING_DISPLAY, 20)
    require(nbody[:15] == bytes.fromhex('4889f0488b7708488b57104889c7ff25'[:30]), 'node String Display shape')
    slot = STRING_DISPLAY + 20 + struct.unpack_from('<i', nbody, 16)[0]
    pad = node.relative.get(slot)
    w = reg.get(STRING_DISPLAY)
    require(w is not None, 'String Display already registered')
    pw = reg.get(pad)
    require(pw is not None and 'Formatter3pad' in pw['label'], 'pad window')
    orels = [r['name'] for r in obj.relocs(sec_idx)]
    return {'va': hex(STRING_DISPLAY), 'bytes': 20, 'node_hex': nbody.hex(), 'node_tail_call_got': hex(slot),
            'node_tail_call_target': hex(pad), 'node_tail_call_registered_window': pw['id'],
            'already_registered_window': w['id'], 'already_registered_component': w['component'],
            'standalone_object_hex': dcode.hex(), 'standalone_object_relocation_symbols': orels,
            'standalone_object_equal_masked': dcode[:-4] == nbody[:-4],
            'note': 'standalone rlib object calls <str as Display>::fmt; node copy tail-calls Formatter::pad directly (inlined); not credited here'}


def check_data(obj: Obj, node: Node, sec_idx: int, off: int, base: int) -> list:
    sec = obj.elf.get_section(sec_idx)
    d = sec.data()[off:]
    rel = {r['offset'] - off: r for r in obj.relocs(sec_idx)}
    nb = node.read(base, len(d))
    words = []
    for o in range(0, len(d), 8):
        if o in rel:
            ptr = node.relative.get(base + o)
            require(ptr is not None, 'node RELATIVE at %x' % (base + o))
            words.append({'offset': o, 'node_pointer': hex(ptr), 'object_symbol': rel[o]['name'], 'r': rel[o]})
        else:
            require(d[o:o + 8] == nb[o:o + 8], 'data word %x+%d' % (base, o))
            words.append({'offset': o, 'equal_bytes': d[o:o + 8].hex()})
    return words


def anchor_checks(obj: Obj, node: Node, reg: dict) -> dict:
    c = {'got': check_got(node, reg)}
    for name, (idx, off) in sorted(obj_targets(obj).items()):
        sec = obj.elf.get_section(idx)
        if name.startswith('.text'):
            require(off == 0, 'Display at section start')
            c['string_display_fmt'] = check_display(obj, node, reg, idx)
        elif name.startswith('.rodata'):
            d = sec.data()[off:]
            end = d.index(b'\x00') + 1
            tmpl = d[:end]
            require(node.read(TEMPLATE, len(tmpl)) == tmpl, 'template bytes')
            c['fmt_template'] = {'va': hex(TEMPLATE), 'bytes': len(tmpl), 'hex': tmpl.hex(), 'equal': True}
        elif sec['sh_size'] == 40:
            words = check_data(obj, node, idx, off, VTABLE)
            for w in words:
                if 'r' in w:
                    p = int(w['node_pointer'], 16)
                    require(p in node.fdes, 'vtable fn pointer is FDE start')
                    w['node_fde_bytes'] = node.fdes[p] - p
                    w['already_registered_window'] = reg[p]['id'] if p in reg else None
                    del w['r']
            c['force_vtable'] = {'va': hex(VTABLE), 'words': words}
        else:
            words = check_data(obj, node, idx, off, LOCATION)
            r = words[0].pop('r')
            flen = struct.unpack_from('<Q', sec.data(), off + 8)[0]
            line, col = struct.unpack_from('<II', sec.data(), off + 16)
            fsec = obj.elf.get_section(r['sym']['st_shndx']).data()
            foff = r['sym']['st_value'] + r['addend']
            fobj = fsec[foff:foff + flen]
            fptr = int(words[0]['node_pointer'], 16)
            require(node.read(fptr, flen) == fobj, 'Location file bytes')
            c['once_location'] = {'va': hex(LOCATION), 'file': fobj.decode(), 'line': line, 'col': col, 'words': words}
    for k in ('string_display_fmt', 'fmt_template', 'force_vtable', 'once_location'):
        require(k in c, 'anchor ' + k)
    return c


def registry_index() -> dict:
    idx = json.loads((ROOT / 'research/byte-windows.json').read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    ws = list(idx.get('windows', []))
    for s in idx.get('shards', []):
        ws += json.loads((ROOT / s).read_text(), object_pairs_hook=_strict_object_pairs_267_0104)['windows']
    iv = lambda x: int(x, 16) if isinstance(x, str) else x
    return {iv(w['start']): w for w in ws if w.get('target') == 'node115'}


def compute() -> tuple[dict, bytes]:
    data = (ROOT / TARGET_REL).read_bytes()
    require(sha(data) == TARGET_SHA256, 'target sha256')
    node = Node(data)
    require(node.fdes.get(FN_VA) == FN_END, 'FDE extent')
    reg = registry_index()
    src = (HERE / 'lib.rs').read_text()
    obj, linked, placed, code, objrel = build(src)
    anchors = anchor_checks(obj, node, reg)
    target = node.read(FN_VA, FN_END - FN_VA)
    require(len(linked) == len(target), 'length %d vs %d' % (len(linked), len(target)))
    cmp = byte_progress.compare(code, target, objrel)
    require(cmp['relocation_qualified'], 'object bytes differ outside relocation fields: %s' % cmp['non_relocation_difference_offsets'])
    controls = {}
    for field in ('home_dir', 'code_dir'):
        _o, alt, _p, _c, _r = build(src.replace('STATIC_CONFIG.cham_dir', 'STATIC_CONFIG.' + field))
        diff = sum(a != b for a, b in zip(alt, target)) + abs(len(alt) - len(target))
        controls['field_' + field] = {'bytes': len(alt), 'equal_to_target': alt == target, 'differing_bytes': diff}
    shift_fail = 0
    for r in placed:
        b = bytearray(linked)
        struct.pack_into('<i', b, r['offset'], struct.unpack_from('<i', b, r['offset'])[0] + 8)
        shift_fail += bytes(b) != target
    controls['plus8_displacement_shift_fails'] = '%d/%d' % (shift_fail, len(placed))
    b = bytearray(linked)
    b[0] ^= 1
    controls['bit0_flip_fails'] = bytes(b) != target
    zeroed = bytearray(linked)
    for r in placed:
        zeroed[r['offset']:r['offset'] + 4] = bytes(4)
    rec = {
        'target_sha256': TARGET_SHA256,
        'rustc': subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip(),
        'flags': '--edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj',
        'window': {'start': hex(FN_VA), 'end': hex(FN_END), 'bytes': FN_END - FN_VA,
                   'source': 'object.bin', 'source_sha256': sha(code),
                   'raw_equal_bytes': cmp['raw_equal_bytes'], 'raw_equal': cmp['raw_equal'],
                   'relocation_bytes': cmp['relocation_bytes'], 'relocation_qualified': cmp['relocation_qualified'],
                   'target_body_sha256': sha(target),
                   'placed_destinations_equal_node': linked == target,
                   'relocation_fields_zeroed_sha256': sha(bytes(zeroed))},
        'object_relocations': objrel,
        'relocations': placed,
        'anchors': anchors,
        'controls': controls,
    }
    return rec, code


def main() -> int:
    rec, code = compute()
    text = json.dumps(rec, indent=2, sort_keys=True) + '\n'
    if '--check' in sys.argv:
        require((HERE / 'records.json').read_text() == text, 'records.json differs')
        require((HERE / 'object.bin').read_bytes() == code, 'object.bin differs')
        print('check OK')
    else:
        (HERE / 'records.json').write_text(text)
        (HERE / 'object.bin').write_bytes(code)
    w = rec['window']
    print('window %s..%s %d B object.bin raw-equal %d/%d, %d object relocations, relocation_qualified=%s, placed destinations equal node=%s' % (
        w['start'], w['end'], w['bytes'], w['raw_equal_bytes'], w['bytes'], len(rec['object_relocations']),
        w['relocation_qualified'], w['placed_destinations_equal_node']))
    for k, v in sorted(rec['controls'].items()):
        print('control', k, v)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
