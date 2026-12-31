"""RE-012. Recheck the native writer, its 20 bindings and eight build variants."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent/'RE-012-i3911-alert-writer'))
from check import (Driver, SHA256, WRITER, PARENT, bind, check_writer, compare,
                   displacement, eh_frame_records, frame, image, require, row, sections, sha)


def object_frame(out, fn):
    hits = []
    for file in out.glob('driver.model.*.o'):
        with file.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').get_symbol_by_name(fn[1]) or []:
                if not sym['st_size']:
                    continue
                section = elf.get_section(sym['st_shndx'])
                require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
                        sym['st_size'] == section.data_size and section.data() == fn[3], 'function')
                links = elf.get_section_by_name('.rela.eh_frame')
                names = elf.get_section(links['sh_link'])
                field, = (r for r in links.iter_relocations()
                          if names.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
                require((field['r_info_type'], field['r_addend']) == (2, 0), 'FDE link')
                hits.append(frame(elf.get_section_by_name('.eh_frame').data(), field['r_offset']-8))
    compiled, = hits
    return compiled


def unwind(im, out, fn, info):
    compiled = object_frame(out, fn)
    native = frame(im.blob, info['fde'])
    table = fn[0].data.get('.gcc_except_table.' + fn[1], b'')
    require(info['lsda'] and len(table) == 36 and not list(fn[0].rela('.gcc_except_table.' + fn[1])), 'LSDA presence')
    target = im.read(info['lsda'], len(table)) if table else b''
    pos = 21 if table else 17
    require(native[:4] == compiled[:4] and native[12:17] == compiled[12:17] and
            native[pos:] == compiled[pos:] and table == target, 'CFI or LSDA')
    return dict(frame=info, source_fde=compiled.hex(), target_fde=native.hex(),
                source_lsda=table.hex(), target_lsda=target.hex())


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent/'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-alert-save'
    reg.LINK.FUNCTIONS = {'writer': (WRITER, 'IP alert configuration savep writer')}
    reg.SHARD = ROOT/'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text().startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text()), indent=2, sort_keys=True)+'\n')


def run(im, info, work):
    rows = {}
    for variant in ('rmp14', 'joint', 'pairs', 'early2', 'early3', 'derive2', 'derive3', 'late2'):
        path = work/variant
        units = Driver(path)
        fn = units.writer()
        rec = row(im, units, WRITER, fn, 0)
        rows[variant] = rec
        if variant != 'rmp14':
            rec['source_hex'] = fn[3].hex()
            continue
        raw = fn[3]
        require(rec['comparison'] and rec['comparison']['relocation_qualified'], 'writer body')
        edges = bind(im, units, fn, rec, PARENT)
        require(len(edges) == 20 and all(e['native_offset'] == e['offset'] for e in edges),
                'no historical offset correction')
        rec.update(component='transport', function='writer', bindings=edges, unwind=unwind(im, path, fn, info))
        callees = []
        for e, (_, _, _, sym) in zip(edges, fn[0].rela(fn[2]), strict=True):
            if 'callee_qualified' in e:
                child = units.func(fn[0], sym)
                witness = row(im, units, e['destination'], child, 0)
                del witness['source_offset']
                witness['source_hex'] = child[3].hex()
                callees.append(witness)
    good = rows.pop('rmp14')
    prior = json.loads((HERE.parent/'RE-012-i3911-alert-writer/records.json').read_text())['parent']
    require(rows['derive3']['source_body_sha256'] == prior['source_body_sha256'], 'historical negative')
    for variant, r in rows.items():
        qualified = bool((r['comparison'] or {}).get('relocation_qualified'))
        require(qualified == (variant in ('early2', 'joint')), 'alternative/control '+variant)
    late = rows['late2']
    require(late['comparison']['equal_non_relocation_bytes'] == 750 and
            late['relocations'][3]['offset'] == 331, 'late read')
    return dict(target_sha256=SHA256, records=[good], controls=rows, callees=callees), raw


def controls(im, record, raw):
    def accepts(buf):
        return len(buf) == len(raw) and compare(raw, buf, record['relocations'])['relocation_qualified'] and all(
            displacement(WRITER, buf, r['offset']) == dest
            for r, dest in zip(record['relocations'], PARENT, strict=True))
    native = bytes.fromhex(record['target'])
    require(accepts(native) and not accepts(native[:-1]) and not accepts(im.read(WRITER+1, len(raw))), 'bounds')
    for pos in range(len(raw)):
        bad = bytearray(native)
        bad[pos] ^= 1
        require(not accepts(bad), 'accepted corruption')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(not args.first.samefile(args.second), 'distinct builds')
    im = image()
    require(sha(im.blob) == SHA256, 'node #115')
    check_writer(im)
    call = im.read(0x477df30, 5)
    require(call[0] == 0xe8 and displacement(0x477df30, call, 1) == WRITER, 'default writer caller')
    info, = (r for r in eh_frame_records(im.blob, sections(im.blob))[1] if r['start'] == WRITER)
    result, raw = run(im, info, args.first)
    require((result, raw) == run(im, info, args.second), 'rebuild drift')
    result['caller'] = dict(address=0x477df30, bytes=call.hex(), fde=im.fde(0x477df30))
    rec, = result['records']
    controls(im, rec, raw)
    for name, body in [('records.json', (json.dumps(result, sort_keys=True, indent=2)+'\n').encode()),
                       ('rebuilt.bin', raw)]:
        if args.write:
            (HERE/name).write_bytes(body)
        require((HERE/name).read_bytes() == body, name)
    if args.register:
        register(result)
    print(HERE.name, SHA256, 'two builds equal')
    for label, r in [('rmp14', rec), *result['controls'].items()]:
        score = r['comparison'] or {}
        print(label, hex(WRITER), r['source_size'], 'vs', len(raw), 'raw', score.get('raw_equal_bytes'),
              'outside fields', score.get('equal_non_relocation_bytes'), '/', score.get('non_relocation_bytes'))
    print('20 RELA fields bound. CFI instructions and 36 LSDA bytes equal.')
    print(len(raw), 'single-byte flips, shifted and truncated controls rejected')
    for r in result['callees']:
        print(hex(r['start']), r['source_size'], 'vs', r['end']-r['start'],
              'qualified', bool((r['comparison'] or {}).get('relocation_qualified')))
