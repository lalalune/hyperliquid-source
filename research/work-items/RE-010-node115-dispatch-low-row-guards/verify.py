"""RE-010 #3924. Bind four row guards to four separate fallible collectors."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-dispatch-low-vault-scope/verify.py'
spec = importlib.util.spec_from_file_location('vault_scope_115', BASE)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
check, read, sha = v.check, v.read, v.sha
RESOLVE = HERE.parent / 'RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src'
CLASSIFIER = HERE.parent / 'RE-010-node115-dispatch-low-asset-scopes/lib'
COLLECT = HERE.parent / 'RE-010-node115-selection-collectors/records.json'
# arm, DEX offset, guard, extent, collector, first downstream call destination
CASES = [
    (2, 0x7c0, 0x5132e10, 90, 0x50fa3b0, 0x5347ce0),
    (2, 0x1330, 0x5132e70, 90, 0x50fa240, 0x5347370),
    (4, 0x7c0, 0x51332c0, 87, 0x50fae20, 0x5346320),
    (4, 0x1330, 0x5133320, 87, 0x50fb250, 0x53482d0),
]
ROUTERS = {0x7c0: (0x4e10080, 0x915ca4, 0x4e102ed, 0x5349d90),
           0x1330: (0x4e0fd10, 0x915b34, 0x4e0ff7d, 0x5349ec0)}
TRY = r'_ZN4core4iter8adapters11try_process17h[0-9a-f]{16}E'
SITES = [(60, 4), (295, 4), (344, 4), (352, 4), (358, 9)]


def validate(case, body, base, field, side):
    _, _, _, size, collector, _ = case
    check(len(body) == size, 'guard extent')
    off = size-13
    check((field['offset'], field['kind'], field['width'], field['addend']) == (off, 4, 4, -4)
          and re.fullmatch(TRY, field['symbol']), 'field metadata')
    check(field['target_destination'] == collector and
          v.dest(body, base, off, 4) == field[side+'_destination'], 'wrong destination')


def extract(elf):
    table = elf.get_section_by_name('.rela.text')
    symbols = elf.get_section(table['sh_link'])
    rows = {r['r_offset']: r for r in table.iter_relocations()}

    def call(fn, off, pattern):
        base, length = fn['st_value'], fn['st_size']
        row = rows[base+off]
        sym = symbols.get_symbol(row['r_info_sym'])
        check((row['r_info_type'], row['r_addend']) == (4, -4) and
              re.fullmatch(pattern, sym.name) and sym['st_info']['type'] == 'STT_FUNC'
              and sym['st_size'] > 0, 'linked call symbol')
        check(v.dest(read(elf, base, length), base, off, 4) == sym['st_value'], 'linked call')
        return sym

    def sites(fn):
        addr = fn['st_value']
        return sorted((pos-addr, row['r_info_type']) for pos, row in rows.items()
                      if addr <= pos < addr+fn['st_size'])

    candidates = {}
    for fn in symbols.iter_symbols():
        match = re.fullmatch(r'_ZN10row_guards5(batch|cloid)17h[0-9a-f]{16}E', fn.name)
        if not match:
            continue
        arm = 2 if match[1] == 'batch' else 4
        size = 90 if arm == 2 else 87
        check(fn['st_size'] == size and fn['st_info']['type'] == 'STT_FUNC'
              and sites(fn) == [(size-13, 4)], 'guard symbol or relocation list')
        guard = read(elf, fn['st_value'], size)
        collector = call(fn, size-13, TRY)
        check(collector['st_size'] == 362 and sites(collector) == SITES, 'collector signature')
        # Trace the concrete monomorphization before choosing a node address.
        tree = call(collector, 60, r'_ZN120_.*BTreeSet.*9from_iter17h[0-9a-f]{16}E')
        vector = call(tree, 44, r'_ZN98_.*SpecFromIter.*9from_iter17h[0-9a-f]{16}E')
        code = read(elf, vector['st_value'], vector['st_size'])
        asset, stride = (56, 80) if arm == 2 else (16, 20)
        check(code[52:58] == bytes([0x8b, 0x73, asset, 0x49, 0x8d, 0x97]) and
              bytes([0x48, 0x83, 0xc3, stride]) in code, 'row field or stride')
        dex = struct.unpack_from('<I', code, 58)[0]
        check(dex in ROUTERS and (arm, dex) not in candidates, 'ambiguous specialization')
        record = dict(arm=arm, dex=dex, compiled_start=fn['st_value'], symbol=fn.name,
                      source_body_sha256=sha(guard), collector_hex=read(elf,collector['st_value'],362).hex(),
                      tree=tree.name, vector=vector.name, vector_start=vector['st_value'],
                      asset=asset, stride=stride, vector_sha256=sha(code), row_load_hex=code[52:62].hex(),
                      relocations=[dict(offset=size-13, kind=4, width=4, addend=-4, symbol=collector.name,
                                        compiled_destination=collector['st_value'])])
        candidates[arm, dex] = record, guard
    records, data = [], b''
    for arm, dex, start, size, target, _ in CASES:
        record, guard = candidates.pop((arm, dex))
        record.update(start=start, end=start+size, source_offset=len(data))
        record['relocations'][0]['target_destination'] = target
        records.append(record)
        data += guard
    check(not candidates, 'extra guards')
    return records, data


def build():
    work = v.ROOT / 'work'
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        env = dict(os.environ, CARGO_HOME=tmp+'/home', CARGO_TARGET_DIR=tmp+'/target')
        subprocess.run(v.BUILD, cwd=HERE, env=env, check=True)
        with open(tmp+'/target/release/row_guards', 'rb') as handle:
            return extract(ELFFile(handle))


def check_router(elf, fdes, arm, dex, start):
    router, table, peer, dex_handler = ROUTERS[dex]
    check(fdes[router] == router+873, 'router extent')
    lea = read(elf, router+28, 7)
    check(lea[:3] == b'\x48\x8d\x0d' and router+35+struct.unpack_from('<i', lea, 3)[0] == table,
          'table base')
    check(v.dest(read(elf,peer,5),peer,1,4) == dex_handler, 'DEX layout peer')
    block = table + struct.unpack('<i',read(elf,table+4*arm,4))[0]
    check(router <= block < router+862 and
          read(elf,block,7) == bytes.fromhex('4883c6084889fb') and
          v.dest(read(elf,block+7,5),block+7,1,4) == start, 'router edge')
    return dict(router=router, table=table, block=block, caller=block+7, dex_peer=peer)


def controls(case, record, source, target):
    field, = record['relocations']
    for side, base, body in [('compiled',record['compiled_start'],source), ('target',case[2],target)]:
        bad = bytearray(body)
        bad[field['offset']] ^= 1
        try:
            validate(case, bad, base, field, side)
        except ValueError as err:
            check(str(err) == 'wrong destination', 'unrelated control failure')
        else:
            raise ValueError('redirected collector accepted')
    bad = bytearray(source)
    bad[14] ^= 1
    check(not v.compare(bad, target, [field])['relocation_qualified'], 'limit mutation accepted')


def replay(elf, fdes, records, data):
    refs = {r['start']:r for r in json.loads(COLLECT.read_bytes())['records']}
    at = 0
    check(len({r['relocations'][0]['compiled_destination'] for r in records}) == 4,
          'shared compiler destination')
    for case, record in zip(CASES, records, strict=True):
        arm, dex, start, size, collector, inner = case
        check(fdes[start] == start+size and fdes[collector] == collector+362 and
              (record['arm'],record['dex'],record['start'],record['end'],record['source_offset'])
              == (arm,dex,start,start+size,at), 'record and FDE bounds')
        source = data[at:at+size]
        at += size
        target = read(elf,start,size)
        field, = record['relocations']
        check(sha(source) == record['source_body_sha256'], 'source hash')
        validate(case,source,record['compiled_start'],field,'compiled')
        validate(case,target,start,field,'target')
        native = read(elf,collector,362)
        peer = refs[collector]
        check(peer['target_body_sha256'] == sha(native) and
              [(r['offset'],r['kind']) for r in peer['relocations']] == SITES and
              v.dest(native,collector,60,4) == inner, 'collector binding')
        witness = v.compare(bytes.fromhex(record['collector_hex']),native,peer['relocations'])
        check(witness['relocation_qualified'], 'collector body')
        metrics = v.compare(source,target,[field])
        check(metrics['relocation_qualified'], 'non-relocation difference')
        record.update(metrics, target_body_sha256=sha(target), target_hex=target.hex(),
                      router=check_router(elf,fdes,arm,dex,start), collector_inner=inner,
                      collector_sha256=sha(native), collector_comparison=witness)
        controls(case,record,source,target)
        print(hex(start), 'arm', arm, 'dex', hex(dex), 'collector', hex(collector),
              'raw', metrics['raw_equal_bytes'], '/', size, 'outside fields',
              metrics['equal_non_relocation_bytes'], '/', size-4, 'rejected 3 mutations')
    check(at == len(data), 'trailing source bytes')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write',action='store_true')
    parser.add_argument('--rebuild',action='store_true')
    args = parser.parse_args()
    path, body = HERE/'records.json', HERE/'rebuilt.hex'
    if args.rebuild or args.write:
        records, data = build()
        check((records,data) == build(), 'two-build mismatch')
        print('Two fresh offline builds agree on all four linked bodies and destinations.')
    else:
        records = json.loads(path.read_text(encoding="utf-8"))['records']
        data = bytes.fromhex(body.read_text(encoding="utf-8"))
    blob = v.NODE.read_bytes()
    check(sha(blob) == v.SHA, 'wrong node digest')
    print(HERE.name, v.SHA)
    fdes = {r['start']:r['end'] for r in v.eh_frame_records(blob)[1]}
    with v.NODE.open('rb') as handle:
        replay(ELFFile(handle),fdes,records,data)
    inputs = [HERE/p for p in ['main.rs','Cargo.toml','Cargo.lock']]
    inputs += [RESOLVE/p for p in ['meta.rs','dexes.rs','resolve.rs']] + [BASE,COLLECT]
    inputs += [CLASSIFIER/p for p in ['lib.rs','err.rs','Cargo.toml']]
    hashes = {str(p.relative_to(v.ROOT)): sha(p.read_bytes()) for p in inputs}
    result = dict(target_sha256=v.SHA, build=v.BUILD, inputs=hashes, records=records)
    text = json.dumps(result,indent=2)+'\n'
    if args.write:
        path.write_text(text, encoding="utf-8")
        body.write_text(data.hex()+'\n', encoding="utf-8")
    check(text == path.read_text(encoding="utf-8") and data.hex()+'\n' == body.read_text(encoding="utf-8"), 'packet drift')


if __name__ == '__main__':
    main()
