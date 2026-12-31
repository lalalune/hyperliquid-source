"""RE-001 #3906. Reconstruct #115 Foundation constants and signed switch displacements."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / 'research/data-windows/foundation-rodata-operands.json'
INVENTORY = HERE.with_name('RE-001-node115-foundation-binary-inventory') / 'inventory.tsv'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def read_inputs():
    d = json.loads((HERE / 'inputs.json').read_bytes())
    require(d['target_sha256'] == SHA, 'target identity')
    rows = d['functions']
    require(len({r['start'] for r in rows}) == len(rows) == 21, 'input count')
    return rows


def compiler(r):
    s, ref = r['source'], r['relocations']
    blob = (ROOT / s['path']).read_bytes()
    if s['encoding'] == 'hex':
        blob = bytes.fromhex(blob.decode())
    else:
        require(s['encoding'] == 'binary', 'source encoding')
    body = blob[s['offset']:][:s['length']]
    require(digest(body) == s['body_sha256'], 'compiler body')
    raw = (ROOT / ref['path']).read_bytes()
    require(digest(raw) == ref['sha256'], 'compiler record')
    record = json.loads(raw)
    for key in ref['pointer'][:-1]:
        record = record[key]
    return body, record, record[ref['pointer'][-1]]


def referent(row, index, field):
    if 'refers' in row:
        kind, value = row['refers'][index]
        require(kind in ('table', 'bytes'), 'unresolved compiler referent')
        return kind, value
    if 'table' in field:
        return 'table', field['table']
    if 'data' in field:
        return 'bytes', field['data']
    if 'constant' in field:
        return 'bytes', field['constant']['bytes']
    if 'operand_data' in row:
        data = row['operand_data'][index]
        require(not data['relocations'], 'nested relocation')
        return 'bytes', data['bytes']
    return 'bytes', row['literals'][str(field['offset'])]


def encode_table(start, base, offsets, boundaries):
    require(offsets and all(v in boundaries for v in offsets), 'jump outside instruction set')
    return b''.join(struct.pack('<i', start + v - base) for v in offsets)


def operand(ins, offset, code, start, field):
    require(field['kind'] == 2 and field.get('width', 4) == 4, 'PC32 field')
    # Capstone 5 reports disp_size=2 on 66-prefixed MOVDQA and UCOMISD.
    # Use the RELA width, RIP ModRM, operand and actual instruction end.
    require(ins.address + ins.disp_offset == offset and ins.address + ins.size == offset + 4
            and ins.bytes[ins.disp_offset-1] & 0xc7 == 5 and ins.bytes[-4:] == bytes(4),
            'RIP displacement')
    mem, = [op for op in ins.operands if op.type == cs.x86.X86_OP_MEM]
    require(mem.mem.base == cs.x86.X86_REG_RIP and not mem.mem.index, 'RIP base')
    return start + offset + 4 + struct.unpack_from('<i', code, offset)[0], mem.size


def derive(r, linked, md):
    a = r['start']
    raw, record, fields = compiler(r)
    require(len(raw) == len(linked) == r['end'] - a, 'body extent')
    require(compare(raw, linked, fields)['relocation_qualified'], 'nonrelocation difference')
    decoded = list(md.disasm(raw, 0))
    require(decoded[-1].address + decoded[-1].size == len(raw), 'instruction extent')
    boundaries = {x.address for x in decoded}
    refs = {x.address+x.disp_offset: x for x in decoded if x.disp_offset}
    sites = dict(r['sites'])
    require(len(sites) == len(r['sites']), 'duplicate site')
    sections = {}
    out = []
    for index, field in enumerate(fields):
        p = field['offset']
        if p not in sites:
            continue
        ins = refs[p]
        addr, width = operand(ins, p, linked, a, field)
        require(addr == sites[p], 'linked destination')
        kind, source = referent(record, index, field)
        add = field['addend']
        site = dict(user=hex(a), instruction=hex(a+ins.address), offset=p, addend=add,
                    opcode=ins.mnemonic, linked=linked[ins.address:p+4].hex())
        if kind == 'table':
            require(ins.mnemonic == 'lea', 'table address')
            if a in (0x1585050, 0x15a0890):
                # These objects have three contiguous four-entry tables. read_object
                # reports the suffix of the entire section relative to each use.
                require(add in (-4, 12, 28) and len(source) == 12 - (add+4)//4, 'table suffix')
                require(addr - (add+4) == sites[35], 'table section base')
                require(add not in sections, 'duplicate table')
                sections[add] = source
                source = source[:4]
            else:
                require(add == -4, 'unexpected table offset')
            site['blocks'] = source
            body = encode_table(a, addr, source, boundaries)
        else:
            body = bytes.fromhex(source)
            if a == 0x15ec360:
                # Three loads from one 43-byte compiler string. Their final
                # two spans overlap by five bytes. Keep the entire object once.
                require(ins.mnemonic == 'movups' and width == 16, 'string load')
                require(add in (-4, 12, 23) and addr - (add+4) == sites[491], 'string addend')
                base, = [f for f in fields if f['offset'] == 491]
                full = bytes.fromhex(base['data'])
                require(field['symbol'] == base['symbol'] and len(full) == 43
                        and body == full[add+4:], 'string suffix')
                if add == -4:
                    out.append((addr, kind, full, site))
                    continue
            else:
                require(add == -4, 'literal addend')
            if ins.mnemonic != 'lea':
                require(len(body) >= width, 'short literal')
                body = body[:width]
            require(body, 'empty compiler literal')
        out.append((addr, kind, body, site))
    if a in (0x1585050, 0x15a0890):
        require(set(sections) == {-4, 12, 28}, 'missing table')
        for add in (12, 28):
            require(sections[add-16][4:] == [v-16 for v in sections[add]], 'inconsistent table suffix')
    require(len(out) == len(sites), 'missing operand')
    return out


def combine(parts):
    result = []
    for addr, kind, body, site in sorted(parts, key=lambda item: item[0]):
        if result and addr < result[-1][0] + len(result[-1][2]):
            base, prev, buf, sites = result[-1]
            pos = addr - base
            n = min(len(body), len(buf)-pos)
            require(prev == kind == 'bytes' and buf[pos:pos+n] == body[:n], 'overlap')
            buf.extend(body[n:])
            sites.append(site)
        else:
            result.append((addr, kind, bytearray(body), [site]))
    return result


def measure():
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(node) == SHA, 'node digest')
    elf = ELFFile(io.BytesIO(node))
    text, ro = (elf.get_section_by_name(s) for s in ('.text', '.rodata'))
    ends = {r['start']: r['end'] for r in eh_frame_records(node)[1]}
    with INVENTORY.open() as handle:
        owned = {int(r['start'], 16): int(r['end'], 16)
                 for r in csv.DictReader(handle, delimiter='\t') if r['decision'] == 'foundation'}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    parts = []
    for r in read_inputs():
        a = r['start']
        require(ends.get(a) == owned.get(a) == r['end'], 'FDE and inventory')
        pos = a - text['sh_addr'] + text['sh_offset']
        parts.extend(derive(r, node[pos:pos+r['end']-a], md))
    # No target .rodata contents enter construction of the comparison bytes.
    objects = combine(parts)
    image = ro.data()
    rows, output = [], bytearray()
    for addr, kind, body, sites in objects:
        off = addr - ro['sh_addr']
        require(0 <= off and off+len(body) <= len(image), 'section extent')
        require(body == image[off:off+len(body)], f'data mismatch at {addr:#x}')
        rows.append(dict(address=hex(addr), size=len(body), kind=kind, offset=len(output),
                         sha256=digest(body), sites=sites))
        output.extend(body)
    print('node #115', SHA, flush=True)
    require(len(parts) == 59 and len({p[0] for p in parts}) == 58 and len(rows) == 56, 'coverage')
    print(len(parts), 'operands', len({x[0] for x in parts}), 'addresses', len(rows), 'windows', flush=True)
    print(Counter(r['kind'] for r in rows), sum(r['size']//4 for r in rows if r['kind']=='table'), 'slots', flush=True)
    print(len(output), 'bytes', digest(output), flush=True)
    return bytes(output), dict(target_sha256=SHA, records=rows)


def shard(doc):
    result = []
    for r in doc['records']:
        a, n = int(r['address'], 16), r['size']
        if a == 0x453040:
            # The EVM RPC list already registers this literal shared with two alert users.
            existing = ROOT / 'research/data-windows/fp-foundation-evm-rpc-list-data-1226.json'
            other, = [x for x in json.loads(existing.read_bytes())['data_windows']
                      if x['address'] == a and x['target'] == 'node115']
            require(other['size'] == n and other['target_body_sha256'] == r['sha256'], 'shared literal')
            continue
        if a == 0x4598a0:
            # The Info API struct holds two u32s followed by this f64.
            existing = ROOT / 'research/data-windows/agy-infoapi-closure-data.json'
            other, = [x for x in json.loads(existing.read_bytes())['data_windows']
                      if x['address'] == a-8 and x['target'] == 'node115']
            src = other['source']
            data = (ROOT / src['path']).read_bytes()[src['offset']:][:src['length']]
            require(other['size'] == len(data) == 16 and n == 8 and
                    digest(data) == src['body_sha256'] == other['target_body_sha256']
                    and data[8:] == struct.pack('<d', 0.32) and digest(data[8:]) == r['sha256'],
                    'shared literal slice')
            continue
        table = r['kind'] == 'table'
        result.append(dict(id=f'node115-foundation-linked-rodata-{a:x}', component='foundation',
            target='node115', section='.rodata', address=a, size=n,
            label=('Switch table' if table else 'Compiler literal') + f' used by {r["sites"][0]["user"]} at {a:#x}',
            target_body_sha256=r['sha256'], evidence=REL+'/records.json',
            source_kind='Rust compiler block offsets or constant operands from the source records in inputs.json',
            source=dict(path=REL+'/placed.bin', encoding='binary', offset=r['offset'],
                        length=n, body_sha256=r['sha256']), relocations=None,
            boundary_basis=('Complete signed PC32 table with in-function block targets' if table else
                            'Compiler referent of a RIP LEA or compiler object covered by fixed-width RIP loads')))
    return dict(schema_version=1, windows=[], data_windows=result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    blob, result = measure()
    for path, data in [(HERE/'placed.bin', blob), (HERE/'records.json', (json.dumps(result, indent=2)+'\n').encode()),
                       (SHARD, (json.dumps(shard(result), separators=(',', ':'))+'\n').encode())]:
        if args.write:
            path.write_bytes(data)
        require(data == path.read_bytes(), f'different {path.name}')
