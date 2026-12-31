"""RE-012 #3927: node #115 clap validator `FnOnce::call_once{{vtable.shim}}` thunks.

  python3 -B verify.py                         re-derive the target facts and compare the committed bodies
  python3 -B verify.py --build OUT [OUT ...] --default-build DOUT [DOUT ...]
                                               require the builds to reproduce the committed bodies and records
  python3 -B verify.py --build OUT --default-build DOUT --write
                                               regenerate compiled.bin, vtables.bin and records.json
--build takes `build.sh OUT` (node1 layout, OUT/hl-node1); --default-build takes `build.sh DOUT default`
(DOUT/hl-default), which supplies the probe vtables of the String validator.
The node binary is read as data only; nothing is executed.
"""
import argparse
import hashlib
import json
import re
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
PLT32 = 4
# target shim, target validator closure, registered validator window, argument type,
# and how the compiled closure is identified in the probe (see README).
ROWS = [
    (0x561fc30, 0x56546c0, 'node115-fp-i3927-hl-node-validator-node-ip-56546c0', 'NodeIp', ('callee', 'read_ipv4_addr')),
    (0x561fca0, 0x564df90, 'node115-fp-i3927-hl-node-validator-chain-564df90', 'Chain', ('owner', 'node..hl_node..Args$u20$as')),
    (0x561fcb0, 0x56544b0, 'node115-fp-i3927-hl-node-validator-u64-56544b0', 'u64', ('body', 528)),
    (0x56200f0, 0x5654a90, 'node115-fp-i3927-hl-node-validator-address-5654a90', 'Address', ('body', 346)),
    (0x5620100, 0x56547d0, 'node115-fp-i3927-hl-node-validator-bool-56547d0', 'bool', ('body', 323)),
    (0x5620110, 0x5659830, 'node115-fp-node-runtime-w13-5659830', 'ReplicaCmdsStyle', ('owner', 'node..hl_node..RunOpts$u20$as')),
    (0x56202e0, 0x5654920, 'node115-fp-i3927-hl-node-validator-user-5654920', 'User', ('callee', 'base..Error$u20$as$u20$core..fmt..Debug')),
]
# The String validator: its closure is inlined into its own shim, which the probe's default layout reproduces
# (both registered by other packets); fourteen vtables name the pair.
STRING = dict(shim=0x561fb30, closure=0x564e0f0, shim_window='node115-cli-structopt-561fb30',
              closure_window='node115-fp-i3927-hl-node-validator-string-564e0f0', vtables=14)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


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


def norm(code):
    return [i.mnemonic + ' ' + re.sub(r'0x[0-9a-f]{3,}', 'X', i.op_str) for i in MD.disasm(code, 0)]


def shim_reaches(body, shim, validator):
    """A 5-byte `jmp rel32` at `shim` that lands on `validator`."""
    return len(body) == 5 and body[0] == 0xe9 and shim + 5 + struct.unpack_from('<i', body, 1)[0] == validator


def target_facts(image, fdes):
    """Shim bytes, FDE extent, jump destination and the vtable that holds the shim."""
    relative = {}
    for sec in image.elf.iter_sections():
        if sec.name == '.rela.dyn':
            for r in sec.iter_relocations():
                if r['r_info_type'] == 8:
                    relative[r['r_offset']] = r['r_addend']
    by_addend = {}
    for slot, addend in relative.items():
        by_addend.setdefault(addend, []).append(slot)
    facts = []
    for shim, validator, window, kind, _ in ROWS:
        require(fdes.get(shim) == 5, f'{shim:#x}: FDE is not exactly 5 bytes')
        body = image.read(shim, 5)
        require(shim_reaches(body, shim, validator), f'{shim:#x}: not a jmp rel32 to {validator:#x}')
        require(image.read(shim + 5, 3) == b'\xcc' * 3, f'{shim:#x}: padding is not int3')
        slots = sorted(by_addend.get(shim, []))
        require(slots, f'{shim:#x}: no vtable slot')
        tables = []
        for slot in slots:
            vt = slot - 0x18
            words = struct.unpack('<6Q', image.read(vt, 48))
            require(vt not in relative and vt + 8 not in relative and vt + 0x10 not in relative
                    and words[0] == 0 and words[1] == 0 and words[2] == 1,
                    f'{shim:#x}: vtable {vt:#x} is not a zero-sized, no-drop closure vtable')
            require(relative.get(vt + 0x20) == validator and relative.get(vt + 0x28) == validator,
                    f'{shim:#x}: vtable {vt:#x} call_mut/call slots do not name {validator:#x}')
            tables.append(f'{vt:#x}')
        require(fdes.get(validator) is not None, f'{validator:#x}: no FDE')
        facts.append(dict(shim=f'{shim:#x}', start=shim, end=shim + 5, validator=f'{validator:#x}',
                          validator_window=window, argument=kind, vtables=tables,
                          body=body.hex(), body_sha256=hashlib.sha256(body).hexdigest()))
    return facts


def dynamic_relocations(image):
    """{slot: (type, addend)} for every .rela.dyn entry."""
    out = {}
    for r in image.elf.get_section_by_name('.rela.dyn').iter_relocations():
        out[r['r_offset']] = (r['r_info_type'], r['r_addend'])
    return out


def probe_vtables(image, shim_va, closure_va):
    """Every 48-byte probe vtable whose slot 3 names `shim_va`; slots 4 and 5 must name the closure."""
    dyn = dynamic_relocations(image)
    ro = image.elf.get_section_by_name('.data.rel.ro')
    lo, hi = ro['sh_addr'], ro['sh_addr'] + ro['sh_size']
    tables = []
    for slot, (kind, addend) in sorted(dyn.items()):
        if kind == 8 and addend == shim_va and lo <= slot - 0x18 and slot + 0x18 <= hi:
            vt = slot - 0x18
            require(dyn.get(vt + 0x20) == (8, closure_va) and dyn.get(vt + 0x28) == (8, closure_va),
                    f'probe vtable {vt:#x}: call_mut/call slots do not name {closure_va:#x}')
            require(not any(vt + o in dyn for o in (0, 8, 0x10)), f'probe vtable {vt:#x}: relocated header')
            tables.append(dict(compiled_va=f'{vt:#x}', body=image.read(vt, 48).hex()))
    return tables


def compiled_facts(path, node):
    """The seven 5-byte vtable shims of the probe, the closure each one reaches and their vtables."""
    image = Image(path)
    syms = {}
    for s in image.elf.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
            syms.setdefault(s['st_value'], (s.name, s['st_size']))
    text = image.elf.get_section_by_name('.text')
    rela = image.elf.get_section_by_name('.rela.text')
    require(rela is not None, 'probe was not linked with --emit-relocs')
    relocs = {r['r_offset']: r for r in rela.iter_relocations()}
    shims = sorted(a for a, (n, size) in syms.items()
                   if size == 5 and 'call_once$u7b$$u7b$vtable.shim' in n
                   and 'augment_clap' in syms.get(a + 5 + struct.unpack_from('<i', image.read(a, 5), 1)[0], ('', 0))[0])
    require(len(shims) == len(ROWS), f'expected {len(ROWS)} validator shims, found {len(shims)}')
    out = {}
    for a in shims:
        body = image.read(a, 5)
        dest = a + 5 + struct.unpack_from('<i', body, 1)[0]
        cname, csize = syms[dest]
        r = relocs.get(a + 1)
        require(r is not None and r['r_info_type'] == PLT32, f'{a:#x}: no PLT32 field at +1')
        ccode = image.read(dest, csize)
        calls = ' '.join(syms.get(int(i.op_str, 16), ('', 0))[0]
                         for i in MD.disasm(ccode, dest) if i.mnemonic == 'call' and i.op_str.startswith('0x'))
        matched = []
        for shim, validator, window, kind, (how, key) in ROWS:
            if how == 'body':
                ok = csize == key and norm(ccode) == norm(node.read(validator, key))
            elif how == 'owner':
                ok = key in cname
            else:
                ok = key in calls and 'node..hl_node..Command$u20$as' in cname
            if ok:
                matched.append(shim)
        require(len(matched) == 1, f'{a:#x}: closure {cname} identifies {len(matched)} rows')
        require(matched[0] not in out, f'{matched[0]:#x}: two compiled shims')
        out[matched[0]] = dict(compiled_va=f'{a:#x}', body=body.hex(), closure=cname, closure_va=f'{dest:#x}',
                               closure_size=csize,
                               relocation=dict(offset=1, width=4, kind=PLT32, addend=r['r_addend'],
                                               symbol=text.name, resolves_to=cname),
                               vtables=probe_vtables(image, a, dest))
    return out


def compare(facts, compiled):
    blob = b''
    rows = []
    for f, (shim, validator, window, kind, how) in zip(facts, ROWS):
        c = compiled[shim]
        source = bytes.fromhex(c['body'])
        target = bytes.fromhex(f['body'])
        rel = [dict(c['relocation'])]
        result = bp.compare(source, target, rel)
        require(result['relocation_qualified'], f'{shim:#x}: not equal outside the relocation field')
        rows.append(dict(f, source_offset=len(blob), source_body_sha256=hashlib.sha256(source).hexdigest(),
                         compiled=c, identified_by=how[0], comparison=result, relocations=rel))
        blob += source
    return blob, rows


def string_target(image, fdes):
    """The fourteen [0, 0, 1, shim, closure, closure] vtables of the String validator."""
    dyn = dynamic_relocations(image)
    shim, closure = STRING['shim'], STRING['closure']
    tables = []
    for slot, (kind, addend) in sorted(dyn.items()):
        if kind == 8 and addend == shim:
            vt = slot - 0x18
            require(image.read(vt, 0x18) == bytes(16) + struct.pack('<Q', 1)
                    and not any(vt + o in dyn for o in (0, 8, 0x10))
                    and dyn.get(vt + 0x20) == (8, closure) and dyn.get(vt + 0x28) == (8, closure),
                    f'String vtable {vt:#x} is not [0, 0, 1, shim, closure, closure]')
            tables.append(f'{vt:#x}')
    require(len(tables) == STRING['vtables'], f'expected {STRING["vtables"]} String vtables, found {len(tables)}')
    require(shim in fdes and closure in fdes, 'String shim/closure without FDE')
    return dict(shim=f'{shim:#x}', validator=f'{closure:#x}', argument='String', vtables=tables,
                shim_window=STRING['shim_window'], validator_window=STRING['closure_window'],
                shim_size=fdes[shim], validator_size=fdes[closure])


def string_compiled(path, node, fdes):
    """The probe shim and closure whose normalized bodies equal the target String pair, and their vtables."""
    image = Image(path)
    syms = {}
    for s in image.elf.get_section_by_name('.symtab').iter_symbols():
        if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
            syms.setdefault(s['st_value'], (s.name, s['st_size']))
    want_shim = norm(node.read(STRING['shim'], fdes[STRING['shim']]))
    want_closure = norm(node.read(STRING['closure'], fdes[STRING['closure']]))
    shims = [a for a, (n, size) in syms.items() if 'call_once$u7b$$u7b$vtable.shim' in n
             and size == fdes[STRING['shim']] and norm(image.read(a, size)) == want_shim]
    require(len(shims) == 1, f'expected one probe String shim, found {len(shims)}')
    shim = shims[0]
    dyn = dynamic_relocations(image)
    closures = {dyn[slot + 8][1] for slot, (kind, addend) in dyn.items()
                if kind == 8 and addend == shim and slot + 8 in dyn}
    require(len(closures) == 1, 'probe String vtables name more than one closure')
    closure = closures.pop()
    cname, csize = syms[closure]
    require(csize == fdes[STRING['closure']] and norm(image.read(closure, csize)) == want_closure,
            f'probe closure {cname} is not the String validator body')
    return dict(compiled_va=f'{shim:#x}', shim=syms[shim][0], closure=cname, closure_va=f'{closure:#x}',
                closure_size=csize, vtables=probe_vtables(image, shim, closure))


def compare_vtables(rows, node):
    """Each target vtable against a probe vtable of the same shim, as a data window."""
    dyn = dynamic_relocations(node)
    blob = b''
    out = []
    for row in rows:
        probe = row['compiled']['vtables']
        require(len(probe) == len(row['vtables']),
                f"{row['shim']}: {len(row['vtables'])} target vtables, {len(probe)} probe vtables")
        for vt_hex, p in zip(row['vtables'], probe):
            vt = int(vt_hex, 16)
            source = bytes.fromhex(p['body'])
            target = node.read(vt, 48)
            rel = [dict(offset=o, width=8, kind=8, addend=dyn[vt + o][1]) for o in (0x18, 0x20, 0x28)]
            result = bp.compare_data(source, target, rel, dyn, vt)
            require(result['relocation_qualified'], f'{vt:#x}: vtable differs outside relocation fields')
            out.append(dict(address=vt, vtable=vt_hex, shim=row['shim'], validator=row['validator'],
                            argument=row['argument'], size=48,
                            target_body_sha256=hashlib.sha256(target).hexdigest(),
                            source_offset=len(blob), source_body_sha256=hashlib.sha256(source).hexdigest(),
                            compiled_va=p['compiled_va'],
                            slots=dict(call_once_shim=row['shim'], call_mut=row['validator'], call=row['validator']),
                            compiled_slots=dict(call_once_shim=row['compiled']['compiled_va'],
                                                call_mut=row['compiled']['closure_va'],
                                                call=row['compiled']['closure_va']),
                            comparison=result, relocations=rel))
            blob += source
    return blob, out


def vtable_controls(vtables, node):
    """Header bit flips, a wrong slot addend and wrong extents are rejected for every vtable."""
    dyn = dynamic_relocations(node)
    shims = sorted({int(v['shim'], 16) for v in vtables})
    flips = addends = extents = 0
    for v in vtables:
        vt = v['address']
        source = node.read(vt, 48)
        for i in range(0x18):
            for bit in range(8):
                mutated = bytearray(source)
                mutated[i] ^= 1 << bit
                require(not bp.compare_data(source, bytes(mutated), v['relocations'], dyn, vt)['relocation_qualified'],
                        'vtable header bit flip accepted')
                flips += 1
        for other in shims:
            if other == int(v['shim'], 16):
                continue
            bad = [dict(r) for r in v['relocations']]
            bad[0]['addend'] = other
            try:
                bp.compare_data(source, source, bad, dyn, vt)
            except ValueError:
                addends += 1
                continue
            raise ValueError('wrong call_once slot accepted')
        for start, size in ((vt, 40), (vt - 8, 48), (vt + 8, 48)):
            moved = node.read(start, size)
            try:
                bp.compare_data(moved, moved, v['relocations'], dyn, start)
            except ValueError:
                extents += 1
                continue
            raise ValueError('wrong vtable extent accepted')
    return dict(vtable_header_bit_flips_rejected=flips, vtable_wrong_shim_slots_rejected=addends,
                vtable_wrong_extents_rejected=extents)


def controls(rows, node, fdes):
    """Every non-relocation bit flip, every wrong destination and both wrong extents are rejected."""
    flips = wrong = extents = 0
    for row in rows:
        source = bytes.fromhex(row['compiled']['body'])
        target = bytes.fromhex(row['body'])
        for bit in range(8):
            mutated = bytearray(target)
            mutated[0] ^= 1 << bit
            require(not bp.compare(source, bytes(mutated), row['relocations'])['relocation_qualified'],
                    'bit flip accepted')
            flips += 1
        shim = int(row['shim'], 16)
        for other in ROWS:
            if other[1] == int(row['validator'], 16):
                continue
            moved = bytearray(target)
            struct.pack_into('<i', moved, 1, other[1] - shim - 5)
            require(shim_reaches(bytes(moved), shim, other[1]), 'control construction failed')
            require(not shim_reaches(bytes(moved), shim, int(row['validator'], 16)), 'wrong destination accepted')
            wrong += 1
        for size in (4, 6):
            require(fdes.get(shim) != size, 'wrong FDE extent accepted')
            try:
                bp.compare(source, node.read(shim, size), row['relocations'])
            except ValueError:
                extents += 1
                continue
            raise ValueError('wrong extent accepted')
    return dict(bit_flips_rejected=flips, wrong_destinations_rejected=wrong, wrong_extents_rejected=extents)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', nargs='*', default=[])
    ap.add_argument('--default-build', nargs='*', default=[])
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    require(hashlib.sha256(NODE.read_bytes()).hexdigest() == NODE_SHA256, 'node #115 digest mismatch')
    node = Image(NODE)
    fdes = node.fdes()
    facts = target_facts(node, fdes)
    records_path = HERE / 'records.json'
    if args.build:
        built = [compiled_facts(Path(b) / 'hl-node1', node) for b in args.build]
        for other in built[1:]:
            require(other == built[0], 'builds disagree')
        compiled = built[0]
    else:
        committed = json.loads(records_path.read_text())
        compiled = {int(r['shim'], 16): r['compiled'] for r in committed['records']}
    if args.default_build:
        built = [string_compiled(Path(b) / 'hl-default', node, fdes) for b in args.default_build]
        for other in built[1:]:
            require(other == built[0], 'default builds disagree')
        string_compiled_facts = built[0]
    else:
        string_compiled_facts = json.loads(records_path.read_text())['string']['compiled']
    blob, rows = compare(facts, compiled)
    string = dict(string_target(node, fdes), compiled=string_compiled_facts)
    vblob, vtables = compare_vtables(rows + [string], node)
    doc = dict(target_sha256=NODE_SHA256, records=rows, string=string, vtables=vtables,
               controls={**controls(rows, node, fdes), **vtable_controls(vtables, node)})
    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if args.write:
        require(len(args.build) >= 1 and len(args.default_build) >= 1, '--write needs --build and --default-build')
        (HERE / 'compiled.bin').write_bytes(blob)
        (HERE / 'vtables.bin').write_bytes(vblob)
        records_path.write_text(text)
    require((HERE / 'compiled.bin').read_bytes() == blob, 'compiled.bin differs')
    require((HERE / 'vtables.bin').read_bytes() == vblob, 'vtables.bin differs')
    require(records_path.read_text() == text, 'records.json differs')
    for r in rows:
        c = r['comparison']
        print(f"{r['shim']} -> {r['validator']} ({r['argument']}) vtables {','.join(r['vtables'])}: "
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside 1 PLT32 field, "
              f"raw {c['raw_equal_bytes']}/{c['bytes']}, compiled {r['compiled']['compiled_va']} by {r['identified_by']}")
    for v in vtables:
        c = v['comparison']
        print(f"vtable {v['vtable']} [0,0,1,{v['shim']},{v['validator']},{v['validator']}] ({v['argument']}): "
              f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside 3 RELATIVE slots, "
              f"compiled {v['compiled_va']}")
    print('controls', json.dumps(doc['controls'], sort_keys=True))
    print('OK', len(rows), 'shims', sum(5 for _ in rows), 'bytes;', len(vtables), 'vtables',
          sum(v['size'] for v in vtables), 'bytes')


if __name__ == '__main__':
    main()
