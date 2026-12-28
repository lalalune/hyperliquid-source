"""Controlled upper writer experiment; no byte-window credit or target execution."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('image_reader', HERE.parent / 'RE-009-i3910-b-hub-owners/verify.py')
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


def authenticate(body, row):
    if len(body) != row['length'] or v.sha(body) != row['sha256']:
        raise ValueError('body extent or digest differs')


def capture(path):
    image = v.Image(path.read_bytes())
    rows = []
    table = image.elf.get_section_by_name('.symtab')
    reloc = image.elf.get_section_by_name('.rela.text')
    names = image.elf.get_section(reloc['sh_link'])
    for sym in table.iter_symbols():
        name = sym.name
        if sym['st_info']['type'] != 'STT_FUNC' or not ('SnapshotRoot' in name and 'drop_in_place' in name or 'bufwriter..BufWriter' in name and '4drop' in name):
            continue
        start, length = sym['st_value'], sym['st_size']
        body = image.read(start, length)
        fields = []
        for r in reloc.iter_relocations():
            off = r['r_offset'] - start
            if 0 <= off < length:
                fields.append(dict(offset=off, kind=r['r_info_type'], addend=r['r_addend'], symbol=names.get_symbol(r['r_info_sym']).name, operand_destination=v.dest(body,start,off)))
        rows.append(dict(symbol=name, start=start, length=length, sha256=v.sha(body), hex=body.hex(), references=fields, credited=False))
    if len(rows) != 3:
        raise ValueError(f'expected root, optional child and writer, got {len(rows)}')
    return sorted(rows, key=lambda r:r['symbol'])


def target():
    data = v.NODE.read_bytes()
    if v.sha(data) != v.SHA:
        raise ValueError('wrong target')
    image = v.Image(data)
    frames = {f['start']: f['end'] for f in v.eh_frame_records(data)[1]}
    rows = []
    for start in [0x4e51090,0x5b269c0,0x582c300]:
        length = frames[start]-start
        body = image.read(start,length)
        rows.append(dict(start=start,length=length,sha256=v.sha(body)))
    return rows


def verify(report):
    for line in (HERE / 'inputs.sha256').read_text(encoding="utf-8").splitlines():
        expected, name = line.split('  ', 1)
        if v.sha((ROOT / name).read_bytes()) != expected:
            raise ValueError('input source digest differs: ' + name)
    if report['target_sha256'] != v.SHA or report['targets'] != target():
        raise ValueError('target records differ')
    for variant, rows in report['builds'].items():
        for row in rows:
            authenticate(bytes.fromhex(row['hex']),row)
            if row['credited']:
                raise ValueError('negative experiment cannot claim credit')
    return report


if __name__ == '__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--capture',type=Path)
    p.add_argument('--variant')
    args=p.parse_args()
    path=HERE/'records.json'
    if args.capture:
        report=json.loads(path.read_text(encoding="utf-8")) if path.exists() else dict(target_sha256=v.SHA, targets=target(),builds={})
        report['builds'][args.variant]=capture(args.capture)
        path.write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    report=verify(json.loads(path.read_text(encoding="utf-8")))
    print(v.SHA)
    print('target lengths', [(hex(r['start']),r['length']) for r in report['targets']])
    for variant,rows in report['builds'].items():
        print(variant,[(r['length'], len(r['references'])) for r in rows])
    print('No registered windows, no equality credit; helper identity remains open.')
