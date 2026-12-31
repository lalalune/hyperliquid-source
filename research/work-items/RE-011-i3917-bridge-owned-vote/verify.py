"""Compare both withdrawal vote writers against node #115 and the original placement map."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind

PRIOR = HERE.parent / 'RE-008-i3926-vote-payment-5afe850'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLS = {
    0x57ce100: 'write_map_len', 0x57ceba0: 'write_array_len',
    0x57cf860: 'write_str', 0x5963a10: 'do_reserve_and_handle',
    0x57d00b0: 'write_uint', 0x57cfd20: 'write_uint',
    0x52f7bf0: 'named_address', 0x52f15d0: 'named_address',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def extract(folder, target, control):
    """Select by type, including serializer configuration, before comparing extents."""
    found = {}
    helpers = {}
    for path in sorted(folder.glob('h-*.h.*.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            for symbol in table.iter_symbols():
                name = symbol.name
                if 'named_address' in name and symbol['st_size'] and symbol['st_info']['type'] == 'STT_FUNC':
                    obj = unwind.Object(path.read_bytes())
                    raw, spans = obj.body(symbol['st_shndx'], symbol['st_value'], symbol['st_size'])
                    helpers[name] = dict(body=raw.hex(), relocations=list(map(list, spans)))
                if (not symbol['st_size'] or symbol['st_info']['type'] != 'STT_FUNC'
                        or '_14WithdrawalVoteNt' not in name or '9Serialize9serialize' not in name
                        or '9rmp_serde6encode10Serializer' not in name):
                    continue
                if '15StructMapConfig' in name:
                    va = 0x5afe9a0
                elif '14FallibleWriter' in name:
                    va = 0x5afe850
                else:
                    continue
                section = elf.get_section(symbol['st_shndx'])
                body = section.data()
                require(va not in found and symbol['st_value'] == 0 and
                        symbol['st_size'] == len(body), name)
                rel = elf.get_section_by_name('.rela' + section.name)
                require(rel['sh_info'] == symbol['st_shndx'], name)
                fields = []
                for r in rel.iter_relocations():
                    dest = table.get_symbol(r['r_info_sym'])
                    field = dict(offset=r['r_offset'], kind=r['r_info_type'],
                                 addend=r['r_addend'], symbol=dest.name)
                    if field['kind'] == 2:
                        literal = elf.get_section(dest['st_shndx']).data()
                        require(dest['st_value'] == 0, name)
                        field['literal'] = literal.decode('ascii')
                    fields.append(field)
                obj = unwind.Object(path.read_bytes())
                frame = obj.frame(symbol['st_shndx'], 0)
                verdict = unwind.cause(frame, target.frame(va))
                print(hex(va), 'size', len(body), 'unwind', verdict, digest(body))
                if not control:
                    require(verdict == 'equal', verdict)
                found[va] = dict(symbol=name, fields=fields, body=body.hex(), unwind=verdict)
    require(set(found) == {0x5afe850, 0x5afe9a0}, 'missing vote writer')
    if not control:
        for row in found.values():
            field, = [f for f in row['fields'] if 'named_address' in f['symbol']]
            row['helper'] = helpers[field['symbol']]
    return found


def semantic_record(doc):
    """Preserve raw names in the first run. Compare Rust type paths across build roots."""
    doc = json.loads(json.dumps(doc, sort_keys=True))
    for row in doc['writers']:
        for entry in [row, *row['fields']]:
            name = entry['symbol']
            if 'literal' in entry:
                # Checked byte for byte by place(); LLVM invents an anonymous label per object.
                del entry['symbol']
            else:
                rust = name.split('.llvm.')[0]
                pretty = subprocess.check_output(['c++filt', '-s', 'rust', '-i', rust], text=True).strip()
                require(pretty != rust, 'Rust demangling failed')
                entry['symbol'] = pretty
    return doc


def place(body, fields, prior, target):
    """Use the earlier packet's symbol destinations. Never read a displacement to patch it."""
    start = prior['start']
    require(len(body) == prior['end'] - start, 'extent')
    result = bytearray(body)
    for field, old in zip(fields, prior['relocations'], strict=True):
        off = field['offset']
        dest = int(old['destination'], 16)
        require((off, field['kind'], field['addend']) == (old['offset'], old['kind'], -4)
                and body[off:off+4] == bytes(4), 'relocation')
        if field['kind'] == 4:
            require(body[off-1] == 0xe8 and dest in target.fdes
                    and CALLS[dest] in field['symbol'], 'wrong helper')
        else:
            require(field['kind'] == 2 and field['literal'] == old['literal'], 'wrong key')
            text = field['literal'].encode()
            require(target.data[dest:dest+len(text)] == text, 'literal bytes')
        struct.pack_into('<i', result, off, dest - start - off - 4)
    require(result == target.body(start, len(body)), 'different code')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('objects', nargs='?', type=Path)
    parser.add_argument('--control', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(args.objects or not (args.control or args.write), 'objects required')
    target = unwind.load_target()
    require(digest(target.data) == SHA, 'wrong capture')
    print('RE-011 #3917 Linux x86-64 #115', SHA)
    path = HERE / 'records.json'
    if args.objects:
        found = extract(args.objects, target, args.control)
    else:
        found = {int(r['start'], 16): r for r in json.loads(path.read_text())['writers']}
    if args.control:
        require([len(bytes.fromhex(found[a]['body'])) for a in sorted(found)] == [306, 563],
                'unexpected control')
        print('Control rejected on both extents')
        return
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    records = []
    for prior in json.loads((PRIOR / 'census.json').read_text())['records']:
        va, caller, site = prior['start'], int(prior['caller'], 16), int(prior['site'], 16)
        insns = md.disasm(target.body(caller, target.frame(caller)['range']), caller)
        require(any(i.address == site and i.mnemonic == 'call' and i.op_str == hex(va)
                    for i in insns), 'caller')
        row = found[va]
        require(row['unwind'] == 'equal', 'unwind verdict')
        body, fields = bytes.fromhex(row['body']), row['fields']
        require(len(body) == target.frame(va)['range'], 'target FDE')
        linked = place(body, fields, prior, target)
        require(digest(body) == prior['source_body_sha256'], 'different pre-link body')
        require(digest(linked) == prior['target_body_sha256'], 'different placed body')
        for offset in range(len(body)):
            bad = bytearray(body)
            bad[offset] ^= 1
            try:
                place(bad, fields, prior, target)
            except ValueError:
                continue
            raise ValueError(f'accepted corruption at {offset}')
        for badbody, badfields in [(body[:-1], fields), (body, fields[:-1]),
                                   (body, [dict(f, symbol='wrong') for f in fields])]:
            try:
                place(badbody, badfields, prior, target)
            except ValueError:
                continue
            raise ValueError('accepted bad input')
        call, = [r for r in prior['relocations'] if 'serialize_newtype_struct' in r['symbol']]
        dest = int(call['destination'], 16)
        helper = bytes.fromhex(row['helper']['body'])
        code = target.body(dest, target.frame(dest)['range'])
        covered = {i for off, width in row['helper']['relocations'] for i in range(off, off + width)}
        different = [i for i, (x, y) in enumerate(zip(helper, code, strict=True)) if x != y and i not in covered]
        print('helper', hex(dest), len(helper), 'bytes, differences outside fields', len(different),
              'first offsets', different[:5])
        raw = sum(a == b for a, b in zip(body, linked))
        print(hex(site), '->', hex(va), 'raw', raw, 'fixed', len(body) - 4 * len(fields),
              'placed', len(linked), 'one flip per byte, truncation, missing field and wrong helper refused')
        records.append(dict(row, start=hex(va), site=hex(site), raw_equal_bytes=raw,
                            placed_sha256=digest(linked)))
    doc = dict(target_sha256=SHA, writers=records)
    if args.write:
        path.write_text(json.dumps(doc, indent=2, sort_keys=True) + '\n')
    expected = json.loads(path.read_text())
    if args.objects:
        require(semantic_record(doc) == semantic_record(expected), 'build or records changed')
    else:
        require(doc == expected, 'records changed')


if __name__ == '__main__':
    main()
