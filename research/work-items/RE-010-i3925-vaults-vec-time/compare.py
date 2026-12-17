"""Offline RE-010 #3925. Compare the Vault Vec writer and follow its direct calls."""
import argparse
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-001-i3925-vaults-vault-rmp-serialize'
sys.path.insert(0, str(BASE))
import verify as v
import register as reg

START = 0x28b9990
END = 0x28b9e21
CALL = 0x221657b
PACKET = str(HERE.relative_to(v.ROOT))


def extract(out):
    funcs = {}
    literals = {}
    for path in sorted(out.glob('x86_64-unknown-linux-gnu/release/deps/' + v.BIN_NAME + '-*.rcgu.o')):
        if path.name.endswith('.rcgu.o.rcgu.o'):
            continue
        obj = path.read_bytes()
        if not obj.startswith(b'\x7fELF'):
            continue
        for name, body, rels in v.object_relocated_functions(obj):
            funcs[name] = body, rels
        with path.open('rb') as file:
            elf = ELFFile(file)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] == 4 and isinstance(sym['st_shndx'], int):
                    sec = elf.get_section(sym['st_shndx'])
                    if sec.name.startswith('.rodata'):
                        off = sym['st_value']
                        literals[sym.name] = sec.data()[off:off+4]
    (name,) = [s for s, (b, _) in funcs.items() if v.SYMBOL_PART in s and len(b) == END-START]
    body, rels = funcs[name]
    # The "Time" allocation lives in another codegen unit.
    for r in rels:
        if r['kind'] == 2 and not r['rodata_bytes']:
            r['rodata_bytes'] = literals[r['symbol']].hex()
    return name, body, rels, funcs


def measure(data, out):
    name, body, rels, funcs = extract(out)
    target = v.va_bytes(data, START, END-START)
    assert all(r['addend'] == -4 and r['kind'] in (2, 4) for r in rels)
    assert v.masked_hits(data, body, rels) == [START]
    stats, dests, strings, neg = v.check(data, START, body, rels)
    assert neg == dict(bit_flips_rejected=1057, bit_flip_sites=1057, reloc_shifts_rejected=28,
                       truncation_rejected=1)
    assert strings == 6 and len(rels) == 28
    assert [bytes.fromhex(r['rodata_bytes']) for r in rels if r['kind'] == 2] == [
        b'Time', b'vault_user', b'leader', b'is_closed', b'allow_deposits', b'always_close_on_withdraw']
    fdes = {r['start']: r for r in v.fde_extents(data)[1] if r['section'] == '.text'}
    caller, = [f for f in fdes.values() if f['start'] <= CALL < f['end']]
    assert v.va_bytes(data, CALL, 5) == b'\xe8' + (START-CALL-5).to_bytes(4, 'little', signed=True)
    helpers = {}
    for r, dest in zip(rels, dests):
        if r['kind'] == 2:
            continue
        assert body[r['offset']-1] == 0xe8
        if hex(dest) in helpers:
            continue
        code, slots = funcs[r['symbol'].removeprefix('.text.')]
        native = v.va_bytes(data, dest, fdes[dest]['end']-dest)
        row = dict(size=len(code), target_size=len(native), object_sha256=v.sha(code),
                   target_sha256=v.sha(native), mask_offsets=[x['offset'] for x in slots])
        if len(code) == len(native):
            mask = v.mask_of(slots)
            row['unmasked_diffs'] = [i for i, (a,b) in enumerate(zip(code,native)) if a != b and i not in mask]
        helpers[hex(dest)] = row
    assert len(helpers) == 10 and sum(h.get('unmasked_diffs') == [] for h in helpers.values()) == 7
    rec = dict(id='node115-i3925-vaults-vec-time-28b9990', start=START, end=END, start_va=hex(START),
               size=len(body), symbol=name, body_offset=0, body_sha256=v.sha(body), source_offset=0,
               source_body_sha256=v.sha(body), target_body_sha256=v.sha(target),
               fde=fdes[START], caller=caller, call_va=hex(CALL), relocations=rels,
               target_relocation_destinations=list(map(hex,dests)), comparison=stats, negative_controls=neg,
               direct_call_comparisons=helpers)
    return body, dict(packet=PACKET, target_sha256=v.TARGET_SHA256, records=[rec])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('out', type=Path, nargs='+', help='fresh Cargo target directory per build')
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = v.load_target()
    body, doc = measure(data, args.out[0])
    for path in args.out[1:]:
        assert measure(data, path) == (body, doc)
    record = doc['records'][0]
    files = {'bodies.bin': body, 'records.json': (json.dumps(doc, indent=1)+'\n').encode()}
    for file, content in files.items():
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
    print(v.TARGET_SHA256, len(args.out), 'build(s)', record['body_sha256'])
    print(hex(START), len(body), 'bytes, unique masked hit, raw equal positions',
          record['comparison']['raw_equal_bytes'], 'six literals equal', record['negative_controls'])
    print('callee VA / object bytes / target bytes / differences outside relocation fields')
    for addr, h in record['direct_call_comparisons'].items():
        print(addr, h['size'], h['target_size'], h.get('unmasked_diffs','extent mismatch'))
    if args.register:
        reg.PACKET = PACKET
        window = reg.window(record, 0)
        window['label'] = 'Vault::serialize Vec writer with out-of-line Time newtype (0x28b9990)'
        for w in reg.vreg.load()['windows']:
            if w['id'] != window['id'] and w['target'] == 'node115':
                assert w['end'] <= START or END <= w['start'], w['id']
        pins = {PACKET+'/'+f: v.sha(b) for f,b in files.items()}
        print('replaced, added', reg.vreg.upsert_windows([window], evidence=pins))


if __name__ == '__main__':
    main()
