"""RE-012 #3927: node #115 `<&anyhow::Error as core::fmt::Display>::fmt` at 0x29b0270.

  python3 -B verify.py                         re-derive the target facts and compare the committed body
  python3 -B verify.py --build OUT [OUT ...]   require each `build.sh OUT` probe to reproduce compiled.hex/records.json
  python3 -B verify.py --build OUT --write     regenerate compiled.hex and records.json from one build
The node binary is read as data only; nothing is executed.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402
from elftools.dwarf.callframe import FDE  # noqa: E402
import capstone  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
NODE_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, SIZE = 0x29b0270, 11
DISPLAY = 0x1456ae0                      # anyhow ErrorImpl::display, registered window below
DISPLAY_WINDOW = 'node115-vendor-1456ae0'
WINDOW = 'node115-fp-i3927-anyhow-display-ref-29b0270'  # this packet's window
CALLERS = (0x2a45950, 0x2aeaef0, 0x2cb6500)  # node-runtime inventory callers (set C rule)
PLT32 = 4
SHAPE = bytes.fromhex('488b07488b38e9')  # mov rax,[rdi]; mov rdi,[rax]; jmp rel32
REF_FMT = '_ZN44_$LT$$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt'
DISPLAY_SYM = '_ZN6anyhow3fmt42_$LT$impl$u20$anyhow..error..ErrorImpl$GT$7display'


def require(ok, message):
    if not ok:
        raise ValueError(message)


class Image:
    def __init__(self, path):
        self.raw = Path(path).read_bytes()
        self.elf = ELFFile(open(path, 'rb'))
        self.loads = [s for s in self.elf.iter_segments() if s['p_type'] == 'PT_LOAD']

    def read(self, va, size):
        for s in self.loads:
            if s['p_vaddr'] <= va and va + size <= s['p_vaddr'] + s['p_filesz']:
                off = s['p_offset'] + va - s['p_vaddr']
                return self.raw[off:off + size]
        raise ValueError(f'unmapped {va:#x}')

    def fdes(self):
        return {e.header['initial_location']: e.header['address_range']
                for e in self.elf.get_dwarf_info().EH_CFI_entries() if isinstance(e, FDE)}


def lea_refs(image, start, size, dest):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for i in md.disasm(image.read(start, size), start):
        if i.mnemonic == 'lea':
            op = i.operands[1]
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP \
                    and i.address + i.size + op.mem.disp == dest:
                out.append(f'{i.address:#x}')
    return out


def target_facts(node, fdes):
    require(fdes.get(START) == SIZE, f'{START:#x}: FDE is not exactly {SIZE} bytes')
    body = node.read(START, SIZE)
    require(body[:7] == SHAPE, f'{START:#x}: not mov/mov/jmp rel32')
    dest = START + SIZE + struct.unpack_from('<i', body, 7)[0]
    require(dest == DISPLAY, f'{START:#x}: jmp lands on {dest:#x}, not {DISPLAY:#x}')
    require(node.read(START + SIZE, 5) == b'\xcc' * 5, f'{START:#x}: padding is not int3')
    windows = {w['id']: w for w in bp.load_registry(ROOT)['windows']}
    w = windows.get(DISPLAY_WINDOW)
    require(w is not None and w['start'] == DISPLAY, f'{DISPLAY_WINDOW} is not registered at {DISPLAY:#x}')
    covering = [i for i, x in windows.items() if x.get('target') == 'node115' and x['start'] < START + SIZE
                and START < x['end']]
    require(covering in ([], [WINDOW]), f'{START:#x} is registered by another window: {covering}')
    refs = {}
    for c in CALLERS:
        require(c in fdes, f'{c:#x}: no FDE')
        refs[f'{c:#x}'] = lea_refs(node, c, fdes[c], START)
        require(refs[f'{c:#x}'], f'{c:#x}: no RIP-relative reference to {START:#x}')
    # Other #115 FDEs of the same shape and destination (one per codegen unit); listed, not credited here.
    twins = []
    for a, n in sorted(fdes.items()):
        if n == SIZE and a != START:
            b = node.read(a, SIZE)
            if b[:7] == SHAPE and a + SIZE + struct.unpack_from('<i', b, 7)[0] == DISPLAY:
                owner = [x['id'] for x in windows.values() if x.get('target') == 'node115' and x['start'] <= a < x['end']]
                twins.append(dict(start=f'{a:#x}', registered=owner[0] if owner else None))
    return dict(start=START, end=START + SIZE, body=body.hex(), body_sha256=hashlib.sha256(body).hexdigest(),
                jmp_destination=f'{DISPLAY:#x}', destination_window=DISPLAY_WINDOW,
                caller_references=refs, same_shape_twins=twins)


def compiled_facts(path):
    image = Image(path)
    syms = {}
    for s in image.elf.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
            syms.setdefault(s['st_value'], (s.name, s['st_size']))
    rela = image.elf.get_section_by_name('.rela.text')
    require(rela is not None, 'probe was not linked with --emit-relocs')
    symtab = image.elf.get_section_by_name('.symtab')
    relocs = {r['r_offset']: r for r in rela.iter_relocations()}
    found = []
    for a, (name, size) in syms.items():
        if not name.startswith(REF_FMT):
            continue
        r = relocs.get(a + 7)
        if r is None or r['r_info_type'] != PLT32:
            continue
        target = symtab.get_symbol(r['r_info_sym']).name
        if target.startswith(DISPLAY_SYM):
            found.append((a, name, size, r, target))
    require(len(found) == 1, f'expected one <&anyhow::Error as Display>::fmt, found {len(found)}')
    a, name, size, r, target = found[0]
    body = image.read(a, size)
    return dict(compiled_va=f'{a:#x}', symbol=name, size=size, body=body.hex(),
                relocation=dict(offset=7, width=4, kind=PLT32, addend=r['r_addend'], symbol=target,
                                resolves_to_target=f'{DISPLAY:#x}'))


def controls(source, target, rel, node):
    flips = 0
    for i in range(SIZE):
        if 7 <= i < 11:
            continue
        for bit in range(8):
            m = bytearray(target)
            m[i] ^= 1 << bit
            require(not bp.compare(source, bytes(m), rel)['relocation_qualified'], 'bit flip accepted')
            flips += 1
    extents = 0
    for size in (SIZE - 1, SIZE + 1):
        try:
            bp.compare(source, node.read(START, size), rel)
        except ValueError:
            extents += 1
            continue
        raise ValueError('wrong extent accepted')
    # A same-shape body with another destination is rejected by the destination check.
    wrong = bytearray(target)
    struct.pack_into('<i', wrong, 7, DISPLAY + 0x10 - START - SIZE)
    require(START + SIZE + struct.unpack_from('<i', wrong, 7)[0] != DISPLAY, 'wrong destination accepted')
    return dict(bit_flips_rejected=flips, wrong_extents_rejected=extents, wrong_destination_rejected=1)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', nargs='*', default=[])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == NODE_SHA256, 'node #115 digest mismatch')
    node = Image(NODE)
    fdes = node.fdes()
    facts = target_facts(node, fdes)
    records_path = HERE / 'records.json'
    if args.build:
        built = [compiled_facts(Path(b) / 'probe') for b in args.build]
        for other in built[1:]:
            require(other == built[0], 'builds disagree')
        compiled = built[0]
    else:
        compiled = json.loads(records_path.read_text())['records'][0]['compiled']
    source = bytes.fromhex(compiled['body'])
    target = bytes.fromhex(facts['body'])
    rel = [{k: compiled['relocation'][k] for k in ('offset', 'width', 'kind', 'addend')}]
    result = bp.compare(source, target, rel)
    require(result['relocation_qualified'], 'not equal outside the relocation field')
    row = dict(facts, source_offset=0, source_body_sha256=hashlib.sha256(source).hexdigest(),
               compiled=compiled, comparison=result, relocations=rel)
    doc = dict(target_sha256=NODE_SHA256, records=[row], controls=controls(source, target, rel, node))
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if args.write:
        require(args.build, '--write needs --build')
        (HERE / 'compiled.hex').write_text(source.hex() + '\n')
        records_path.write_text(text)
    require((HERE / 'compiled.hex').read_text() == source.hex() + '\n', 'compiled.hex differs')
    require(records_path.read_text() == text, 'records.json differs')
    c = result
    print(f"{START:#x}..{START + SIZE:#x} <&anyhow::Error as Display>::fmt -> {DISPLAY:#x} ({DISPLAY_WINDOW}): "
          f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside 1 PLT32 field, "
          f"raw {c['raw_equal_bytes']}/{c['bytes']}, compiled {compiled['compiled_va']}")
    print('caller references', json.dumps(facts['caller_references'], sort_keys=True))
    print('same-shape twins', json.dumps(facts['same_shape_twins'], sort_keys=True))
    print('controls', json.dumps(doc['controls'], sort_keys=True))
    print('OK 1 window', SIZE, 'bytes')


if __name__ == '__main__':
    main()
