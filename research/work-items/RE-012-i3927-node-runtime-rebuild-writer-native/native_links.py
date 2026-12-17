"""Authenticate the published writer disassembly independently of both live links."""
from hashlib import sha256
import json
import struct
from types import SimpleNamespace

RESULTS = 'fe1248dd1a6d173040d39f5566d3e04bf5e07b8f6fc628c6cf7040170a55f190'
INSTRUCTIONS = '4daf9b83eb610a32de6057fc41bf2e244be605f10c4667cec24f528ea362e49d'
PENDING = 0x61c60


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def render(cs, base, target, va, source):
    return '\n'.join(
        f'{name} {i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip()
        for name, data, addr in [('target', target, base), ('source', source, va)]
        for i in cs.disasm(data, addr)
    ) + '\n'


def history(here, cs, m, base, target):
    saved = (here / 'results.json').read_bytes()
    lines = (here / 'instructions.txt').read_bytes()
    require(digest(saved) == RESULTS and digest(lines) == INSTRUCTIONS, 'published evidence changed')
    record = json.loads(saved)
    body = b''.join(bytes.fromhex(line.split()[2]) for line in lines.decode().splitlines()
                    if line.startswith('source '))
    require(len(body) == 238 and digest(body) == record['source_body_sha256'], 'archived source')
    require(render(cs, base, target, PENDING, body).encode() == lines, 'archived disassembly')
    # Only five source bindings. Repeated indirect deallocation sites share one slot.
    operands, got, roles = {}, {}, {}
    for r in record['source_relocations']:
        role, slot, linked = r['role'], r['source_operand'], r['resolved_destination']
        require(m.dest(body, PENDING, r['offset']) == slot, 'archived displacement')
        require(operands.setdefault(role, slot) == slot, 'inconsistent source slot')
        require(roles.setdefault(linked, role) == role, 'aliased source roles')
        if r['kind'] == 9:
            require(got.setdefault(slot, linked) == linked, 'inconsistent GOT')
        else:
            require(slot == linked, 'direct source call')
    require(len(operands) == 5 and len(got) == 2, 'archived roles')
    return record, body, operands, SimpleNamespace(relative=got), roles


def replay_link(m, image, record, archived, old_body, operands, node):
    """Use a complete retained-relocation link, including its native output symbols."""
    tab = image.elf.get_section_by_name('.symtab')
    names = {s['st_value']: s.name for s in tab.iter_symbols()
             if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
    addresses = record['addresses']
    sections = list(image.elf.get_section_by_name('.rela.text').iter_relocations())
    result = {}
    for name in ('Pending', 'Branch', 'Entry'):
        va = addresses[name]
        refs = {}
        if name == 'Pending':
            size = 238
            role_at = {r['offset']: r['role'] for r in archived['source_relocations']}
            require(len(role_at) == 7, 'source binding count')
        else:
            size = m.LENGTH[name]
            role_at = m.SITES[name]
        require(image.frame(va, size)['start'] == va, 'source FDE')
        code = image.read('.text', va, size)
        for r in sections:
            off = r['r_offset'] - va
            if not 0 <= off < size:
                continue
            require(off not in refs and off in role_at, 'unexpected field')
            role = role_at[off]
            sym = tab.get_symbol(r['r_info_sym'])
            if role == m.RESUME:
                require(sym.name == role and sym['st_shndx'] == 'SHN_UNDEF', 'unwind import')
            else:
                require(sym['st_value'] == addresses[role] and names[addresses[role]] == sym.name,
                        'exact linked symbol')
            kind = 9 if role in (m.FREE, m.PANIC) else 4
            require(r['r_info_type'] == kind and r['r_addend'] == -4, 'relocation kind/addend')
            refs[off] = (kind, -4, sym.name)
        require(list(refs) == list(role_at), 'missing or reordered field')

        def verify(candidate, off, role):
            if name == 'Pending' and off == 37:
                require(candidate[off-3:off] == b'\x4c\x8b\x35', 'deallocator MOV')
                addr = m.dest(candidate, va, off)
                image.read('.got', addr, 8)
                require(image.got.get(addr) == addresses[m.FREE], 'deallocator MOV slot')
                return addr
            return image.operand(candidate, va, off, role, addresses)

        rows = []
        for off, role in role_at.items():
            dst = verify(code, off, role)
            rows.append(dict(offset=off, kind=refs[off][0], width=4, addend=-4,
                             role=role, symbol=refs[off][2], source_operand=dst,
                             resolved_destination=addresses.get(role, dst)))
            damaged = bytearray(code)
            damaged[off] ^= 1
            try:
                verify(damaged, off, role)
            except (ValueError, KeyError):
                continue
            raise ValueError(f'accepted changed {name} binding +{off:#x}')
        if name == 'Pending':
            original = old_body
            old_va = PENDING
        else:
            # The old report retained complete helper hashes, FDEs and comparisons
            # but no standalone helper slices. Re-encode the *source* helper's
            # link fields at the independently recorded old source addresses.
            # No target byte or live comparison is modified.
            prior, = [v for v in archived['helper_comparisons'] if v['name'] == name]
            old_va = prior['source_frame']['start']
            require(old_va == operands[name], 'historical helper address')
            original = bytearray(code)
            for off, role in role_at.items():
                struct.pack_into('<i', original, off, operands[role] - old_va - off - 4)
            require(digest(original) == prior['source_sha256'], 'archived helper hash')
            tb = node.read('.text', m.CALLEES[name], size)
            require(m.compare(original, tb, rows) == prior['comparison'], 'archived helper comparison')
            m.compare_body(name, code, tb, image, node, va, addresses, refs)
        changes = m.compare(code, original, rows)
        require(changes['relocation_qualified'], 'non-relocation source drift')
        for off, role in role_at.items():
            require(m.dest(original, old_va, off) == operands[role], 'historical helper operand')
        covered = {off+i for off in role_at for i in range(4)}
        for pos in range(size):
            if pos not in covered:
                damaged = bytearray(code)
                damaged[pos] ^= 1
                require(m.compare(damaged, original, rows)['non_relocation_difference_offsets'] == [pos],
                        'unmasked mutation')
        result[name] = dict(frame=image.frame(va, size), fields=rows,
                            unmasked_mutations=size-len(covered), displaced_mutations=len(role_at),
                            changed_offsets=changes['raw_difference_offsets'],
                            live_sha256=digest(code), archived_sha256=digest(original),
                            live_hex=code.hex(), reconstructed_archive_hex=original.hex())
    return result


def compare_reports(fresh, archived, link):
    # Check every report field. Link fields must describe the exact already
    # verified ELF. The published report stays immutable and separately pinned.
    current = json.loads(json.dumps(fresh))
    old = json.loads(json.dumps(archived))
    for key, report in [('live_sha256', current), ('archived_sha256', old)]:
        require(report.pop('source_body_sha256') == link['Pending'][key], 'source digest')
    new_rows = current.pop('source_relocations')
    old_rows = old.pop('source_relocations')
    require(len(new_rows) == len(old_rows) == 7, 'pending references')
    for new, before, verified in zip(new_rows, old_rows, link['Pending']['fields']):
        require(new == {k: v for k, v in verified.items() if k != 'symbol'}, 'fresh operand record')
        for field in ('source_operand', 'resolved_destination'):
            new.pop(field)
            before.pop(field)
        require(new == before, 'pending relocation changed')
    for new, before in zip(current['helper_comparisons'], old['helper_comparisons']):
        name = before['name']
        require(new.pop('source_sha256') == link[name]['live_sha256']
                and before.pop('source_sha256') == link[name]['archived_sha256'], 'helper record')
        require(new['source_frame'] == link[name]['frame'], 'live CFI record')
        if name == 'Branch':
            a, b = new['source_frame'], before['source_frame']
            move = a.pop('cie') - b.pop('cie')
            require(move == a.pop('fde') - b.pop('fde') and move in (-28, 0),
                    'unobserved CIE/FDE relocation')
    require(current == old, 'report drift outside the authenticated link fields')
