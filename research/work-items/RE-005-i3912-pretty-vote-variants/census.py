"""RE-005 #3912. Follow the JSON VoteGlobalAction and Hip3DeployAction edges into TaggedSerializer."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT / 'research/work-items'
REL = 'research/work-items/RE-005-i3912-pretty-vote-variants'
sys.path[:0] = [str(PACKETS/'RE-005-vote-compare-4d3ae00'), str(PACKETS/'RE-005-i3912-spot-deploy-rmp')]
import link
import check as spot
from byte_windows_io import replace_windows
from byte_progress import require, digest, compare, load_registry
import register_census_delta

R = spot.R
WINDOW_PREFIX = 'node115-aw-pretty-vote-'
PARENT = 0x53bf840
# Site -> (callee, bytes, key, payload serializer if outlined)
VOTES = {
    0x53bf893: (0x512b0b0, 1020, 'a', None),
    0x53bf8cf: (0x512d500, 978, 'qqq', 0x53af860),
    0x53bfe08: (0x512f730, 1071, 'iii', 0x501f1d0),
    0x53c0bcc: (0x5122c80, 1071, 'n', 0x501dbb0),
    0x53c0d0f: (0x512bca0, 1071, 'c', 0x5038470),
    0x53c0dde: (0x51257b0, 1071, 'h', 0x5019480),
    0x53c0f47: (0x5125be0, 1071, 's', 0x5023840),
    0x53c0f83: (0x51228b0, 962, 'YY', 0x50cc490),
    0x53c1351: (0x5130380, 1071, 'j', 0x504a4a0),
    0x53c1df4: (0x5124dd0, 969, 'cc', 0x50fc010),
    0x53c1e5e: (0x5129570, 1037, 'EE', None),
    0x53c1f93: (0x51249d0, 1020, 'ZZ', None),
}
HIP = {
    0x519dad8: (0x5128780, 1071, 'setMarginModes', 0x503fdb0),
    0x519e155: (0x51257b0, 1071, 'setMarginTableIds', 0x5019480),
}
FEES = {0x519d20e: (0x512da40, 754, 'setDeployerFees', 0x5013810)}
SITES = {**VOTES, 0x519dad8: HIP[0x519dad8], **FEES}
DIRECT = {'serialize_entry': 0x509a2b0, 'serialize_key': 0x510d230, 'format_escaped_str_contents': 0x50a3510,
          'do_reserve_and_handle': 0x5963a10}
SLOTS = {'memcpy': 0x64df508, 'panicking5panic': 0x64df730,
         'panic_const_add_overflow': 0x64df520, 'panic_const_sub_overflow': 0x64df848}


def load(folder):
    release = folder / R.TRIPLE / 'release'
    exe = release/'alt-action-harness'
    files = list((release/'deps').glob('alt_action_harness-*.o'))
    require(len({p.name.split('.')[0] for p in files}) == 1, 'need a clean build')
    funcs = {}
    for p in sorted(files):
        if p.read_bytes()[:4] == b'\x7fELF':
            for name, body, fields in R.read_object(p)[0]:
                funcs[name] = p, body, fields
    linked = {}
    for line in subprocess.check_output(['nm', '-S', exe], text=True).splitlines():
        parts = line.split()
        if len(parts) == 4 and parts[2] in ('t', 'T'):
            linked[parts[3]] = (int(parts[0], 16), int(parts[1], 16))
    return exe.read_bytes(), linked, funcs


def qualified(fn, target):
    _, code, fields = fn
    return len(code) == len(target) and compare(code, target, [f for f, _ in fields])['relocation_qualified']


def edges(im, funcs, parent, variant, sites):
    for name, fn in funcs.items():
        if variant+'$GT$9serialize' not in name or not qualified(fn, im.body(parent)):
            continue
        mapping = {}
        labels = []
        for f, ref in fn[2]:
            site = parent + f['offset'] - 1
            if ref[0] in ('table', 'bytes'):
                require(R.refers(im, parent, f['offset'], ref), 'parent data')
                if ref[0] == 'bytes':
                    labels.append(bytes.fromhex(ref[1]))
            if site in sites:
                dest, size, key, _ = sites[site]
                require(labels[-2:] == [variant.encode(), key.encode()], 'variant key')
                require(f['kind'] == 4 and ref[0] == 'symbol' and 'TaggedSerializer' in ref[1]
                        and 'serialize_newtype_variant' in ref[1], 'caller symbol')
                require(im.at(site, 1) == b'\xe8' and im.operand(site, 1) == dest
                        and im.ends[dest] == dest+size, 'target call or FDE')
                mapping[site] = ref[1]
        if mapping.keys() == sites.keys():
            yield name, mapping


def frames(blob):
    return {f['start']: f for f in R.eh_frame_records(blob)[1]}


def dynamics(im):
    rela, = [s for s in im.sections if s['name'] == '.rela.dyn']
    relative = {a: v for a, k, v in R.rows(im.at(rela['address'], rela['size'])) if k == 8}
    with R.NODE.open('rb') as fh:
        elf = ELFFile(fh)
        dyn = elf.get_section_by_name('.dynsym')
        slot, = [a for a, k, v in R.rows(im.at(rela['address'], rela['size']))
                 if k & 0xffffffff == 6 and dyn.get_symbol(k >> 32).name == 'memcpy' and v == 0]
        require(slot == SLOTS['memcpy'], 'memcpy import')
    return relative


# Adapted from RE-005-i3912-retracement-json for merged string sections.
def rust_location(obj, name, offset):
    with obj.open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.symtab')
        function, = table.get_symbol_by_name(name)
        require(function['st_value'] == 0, 'function offset')
        section = elf.get_section_by_name('.rela' + elf.get_section(function['st_shndx']).name)
        rel, = [r for r in section.iter_relocations() if r['r_offset'] == offset]
        sym = table.get_symbol(rel['r_info_sym'])
        data = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and data.data_size == 24, 'Location')
        file_ref, = elf.get_section_by_name('.rela' + data.name).iter_relocations()
        file_sym = table.get_symbol(file_ref['r_info_sym'])
        _, size, line, col = struct.unpack('<QQII', data.data())
        path = elf.get_section(file_sym['st_shndx']).data()[file_sym['st_value']:]
        require(file_ref['r_offset'] == 0 and file_ref['r_info_type'] == 1 and
                file_ref['r_addend'] == 0 and len(path) >= size + 1 and path[size] == 0 and
                path[:size].endswith(b'/serde_json-1.0.154/src/ser.rs'), 'source path')
        return line, col


def collection_witness(im, dest):
    if dest == 0x5023840:
        folder, file = 'RE-002-i3929-json-collect-seq-p10', 'comparison.json'
    else:
        folder, file = 'RE-002-i3929-pair-store-json-seq', 'census.json'
    doc = json.loads((PACKETS/folder/file).read_bytes())
    require(doc['target_sha256'] == R.SHA, 'collect_seq target')
    r, = [r for r in doc['records'] if r['start'] == dest]
    target = im.body(dest)
    source = (PACKETS/folder/'bodies.bin').read_bytes()[r['source_offset']:][:len(target)]
    symbol = r.get('symbol') or r['source_symbol']
    require(r['end'] == im.ends[dest] and 'collect_seq' in symbol and
            digest(target) == r['target_body_sha256'] and digest(source) == r['source_body_sha256']
            and compare(source, target, r['relocations'])['relocation_qualified'], 'collection witness')
    return dict(packet=folder, file=file, source_sha256=digest(source))


def fee_edges(im, funcs, collection):
    # The collector itself differs. Compare its call sequence and the callees separately.
    sites = [0x5013982, 0x50139d9, 0x5013a1f, 0x5013ab3, 0x5013b38, 0x5013b86,
             0x5013bc0, 0x5013be4, 0x5013c0c, 0x5013c3c, 0x5013c66, 0x5013c88,
             0x5013c9a, 0x5013ce2, 0x5013d58, 0x5013d82, 0x5013da9, 0x5013dca,
             0x5013deb, 0x5013e0c, 0x5013e30]
    names = {0x51382d0: 'Iterator$GT$4next', 0x50a3510: 'format_escaped_str_contents',
             0x519a2b0: 'Hip3DeployerFee$GT$9serialize', 0x5963a10: 'do_reserve_and_handle'}
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = list(decoder.disasm(im.body(0x5013810), 0x5013810))
    require(instructions[-1].address + instructions[-1].size == im.ends[0x5013810]
            and [i.address for i in instructions if i.mnemonic == 'call'] == sites, 'call sites')
    edges = []
    calls = [(f, ref) for f, ref in funcs[collection][2] if f['kind'] == 4]
    for site, (field, (kind, name)) in zip(sites, calls, strict=True):
        dest = im.operand(site, 1)
        require(im.at(site, 1) == b'\xe8' and kind == 'symbol' and names[dest] in name
                and qualified(funcs[name], im.body(dest)), 'collector callee')
        if dest == 0x519a2b0:
            literals = []
            for f, ref in funcs[name][2]:
                if ref[0] == 'bytes':
                    require(R.refers(im, dest, f['offset'], ref), 'fee field')
                    literals.append(bytes.fromhex(ref[1]))
            require(literals == [b'scale', b'growthMode'], 'fee keys')
        edges.append(dict(site=site, object_offset=field['offset'], destination=dest,
                          symbol=R.short(name), source_sha256=digest(funcs[name][1]),
                          target_sha256=digest(im.body(dest))))
    return edges


def entry_witness(im, dest):
    folder = 'RE-002-node115-thinlto-wave4-census'
    records = json.loads((PACKETS/folder/'census.json').read_bytes())['records']
    r, = [r for r in records if r['start'] == dest]
    target = im.body(dest)
    source = (PACKETS/folder/'bodies.bin').read_bytes()[r['source_offset']:][:len(target)]
    require('SerializeMap15serialize_entry' in r['symbol'] and r['end'] == im.ends[dest]
            and digest(target) == r['target_body_sha256'] and digest(source) == r['source_body_sha256']
            and compare(source, target, r['relocations'])['relocation_qualified'], 'entry witness')
    return dict(packet=folder, source_sha256=digest(source))


def bindings(im, relative, funcs, name, start, nested):
    obj, code, fields = funcs[name]
    out = []
    for f, (kind, arg) in fields:
        off = f['offset']
        require(f['width'] == 4 and f['addend'] == -4 and code[off:off+4] == bytes(4), 'field')
        addr = im.operand(start, off)
        row = dict(destination=addr, offset=off)
        if kind == 'bytes':
            require(f['kind'] == 2 and bytes.fromhex(arg) == b'internal error: entered unreachable code'
                    and im.at(addr, 40).hex() == arg, 'panic string')
            row['literal'] = arg
        elif kind == 'data':
            _, size, line, col = struct.unpack('<QQII', im.at(addr, 24))
            require(f['kind'] == 2 and rust_location(obj, name, off) == (line, col)
                    and im.at(relative[addr], size).endswith(b'/serde_json/src/ser.rs'), 'Location')
            row.update(path_va=relative[addr], line=line, column=col)
        elif kind == 'symbol':
            row['symbol'] = R.short(arg)
            dest = addr
            if f['kind'] == 9:
                slot, = [slot for suffix, slot in SLOTS.items() if arg.endswith(suffix)]
                require(slot == addr, 'GOT')
                if arg == 'memcpy':
                    out.append(row)
                    continue
                dest = relative[slot]
                row['pointee'] = dest
            else:
                require(f['kind'] == 4 and code[off-1] == 0xe8, 'PLT32 call')
                matches = [a for label, a in DIRECT.items() if label in arg]
                if matches:
                    require(matches == [addr], 'direct call')
                else:
                    key = {0x53af860: 'Window$GT$', 0x50cc490: 'ValidatorL1VoteAction$GT$',
                           0x50fc010: 'itoa..private'}.get(nested, 'collect_seq')
                    require(addr == nested and key in arg, 'payload edge')
                    nested = None
            if dest == 0x5013810:
                row['callee_checks'] = fee_edges(im, funcs, arg)
            elif dest == 0x509a2b0:
                row['entry_witness'] = entry_witness(im, dest)
            elif 'collect_seq' in arg:
                row['separate_build'] = collection_witness(im, dest)
            target = im.body(dest)
            source = funcs[arg]
            row.update(target_bytes=len(target), target_sha256=digest(target),
                       object_bytes=len(source[1]), object_sha256=digest(source[1]),
                       qualified=qualified(source, target))
            require(row['qualified'] or 'separate_build' in row or dest in (0x50cc490, 0x5013810, 0x509a2b0),
                    'unexpected unmatched helper')
        else:
            raise ValueError(kind)
        out.append(row)
    require(nested is None, 'missing nested serializer')
    return out


def measure(im, fdes, relative, folder):
    exe, linked, funcs = load(folder)
    ef = frames(exe)
    selected, callers = {}, {}
    for parent, variant, sites in [(PARENT, 'VoteGlobalAction', VOTES),
                                   (0x519d650, 'Hip3DeployAction', HIP),
                                   (0x519c740, 'Hip3DeployAction', FEES)]:
        choices = []
        for name, mapping in edges(im, funcs, parent, variant, sites):
            count = sum(qualified(funcs[n], im.body(sites[s][0])) for s, n in mapping.items())
            choices.append((count, name, mapping))
        scores = sorted(c for c, _, _ in choices)
        print(hex(parent), variant, 'caller candidates', scores)
        require(scores == [0, len(sites)], 'sibling control')
        (_, caller, matches), = [row for row in choices if row[0] == len(sites)]
        callers[hex(parent)] = R.short(caller)
        selected.update(matches)
    duplicate = selected.pop(0x519e155)
    other = bindings(im, relative, funcs, duplicate, 0x51257b0, 0x5019480)
    require(funcs[duplicate][1] == funcs[selected[0x53c0dde]][1], 'shared target')
    print('0x519e155 setMarginTableIds shares 0x51257b0 with h, counted once')
    compact = {0x53b16f3: (0x512a040, 3846, 'YY', None)}
    sizes = sorted(len(funcs[m[0x53b16f3]][1])
                   for _, m in edges(im, funcs, 0x53affb0, 'VoteGlobalAction', compact))
    require(sizes == [654, 962], 'compact YY control')
    print('0x53b16f3 compact YY candidates', sizes, 'target 3846, excluded')
    require(len(set(selected.values())) == len(SITES), 'one symbol per body')
    records, bodies = [], bytearray()
    for site, (start, size, key, nested) in SITES.items():
        name = selected[site]
        obj, code, fields = funcs[name]
        address, n = linked[name]
        require(n == size, 'linked extent')
        frame = link.frame(exe, ef[address], size)
        require(frame == link.frame(im.data, fdes[start], size), 'CIE and CFI')
        ops = bindings(im, relative, funcs, name, start, nested)
        masks = [f for f, _ in fields]
        target = im.body(start)
        raw = compare(code, target, masks)
        require(raw['relocation_qualified'] and raw['non_relocation_bytes'] == size-4*len(masks), 'mask')
        fixed = set(range(size)) - {f['offset']+j for f in masks for j in range(4)}
        def valid(data):
            return (len(data) == size and all(data[i] == code[i] for i in fixed)
                    and all(start+op['offset']+4+struct.unpack_from('<i', data, op['offset'])[0]
                            == op['destination'] for op in ops))
        require(valid(target) and not valid(target[:-1]) and not valid(target+b'\0'), 'bounds')
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            require(not valid(bad), 'mutation')
        records.append(dict(start=start, end=start+size, caller_site=site, key=key,
                            symbol=R.short(name), source_offset=len(bodies), source_body_sha256=digest(code),
                            target_sha256=digest(target), frame=frame, comparison=raw,
                            relocations=masks, operands=ops))
        bodies.extend(code)
        print(hex(site), key, hex(start), hex(start+size), raw['raw_equal_bytes'],
              raw['non_relocation_bytes'], len(masks), 'nested', hex(nested) if nested else '-')
    require(len({r['source_body_sha256'] for r in records}) == 9 and
            len({r['target_sha256'] for r in records}) == len(SITES), 'twin census')
    require(sum('separate_build' in o for r in records for o in r['operands']) == 7, 'map count')
    print('0x5013810 collector differs, 21 direct calls with matching callee bodies, fee keys scale growthMode')
    print('14 target hashes, 9 object body hashes, 7 separate collect_seq witnesses')
    failed = [(op['destination'], op['object_bytes'], op['target_bytes'])
              for r in records for op in r['operands'] if op.get('qualified') is False]
    print('unmatched helper destinations (object, target)',
          [(hex(a), c, t) for a, c, t in sorted(set(failed))])
    return dict(target_sha256=R.SHA, callers=callers,
                set_margin_table_ids_operands=other, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', type=Path, nargs=2)
    parser.add_argument('--vector', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    require(args.builds[0].resolve() != args.builds[1].resolve(), 'distinct builds')
    im = R.Image(R.NODE.read_bytes())
    print('RE-005 #3912 Linux x86-64 node #115', R.SHA)
    fdes, relative = frames(im.data), dynamics(im)
    if args.vector:
        _, _, funcs = load(args.vector)
        controls = sorted([len(funcs[m[site]][1]) for site in HIP]
                          for _, m in edges(im, funcs, 0x519d650, 'Hip3DeployAction', HIP))
        require(controls == [[572, 572], [872, 872]], 'vector control')
        fees = sorted(len(funcs[m[0x519d20e]][1])
                      for _, m in edges(im, funcs, 0x519c740, 'Hip3DeployAction', FEES))
        require(fees == [572, 872], 'fee vector control')
        print('Hip3DeployAction vector control', controls, 'fees', fees)
    doc, data = measure(im, fdes, relative, args.builds[0])
    require((doc, data) == measure(im, fdes, relative, args.builds[1]), 'independent builds')
    rows = doc['records']
    print('bytes', len(data), 'raw', sum(r['comparison']['raw_equal_bytes'] for r in rows),
          'fixed', sum(r['comparison']['non_relocation_bytes'] for r in rows))
    print('Equal CIE/CFI, no LSDA. Rejected all single-byte XOR-1 mutations and +/-1 lengths.')
    for file, blob in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', data)]:
        if args.write:
            (HERE/file).write_bytes(blob)
        require((HERE/file).read_bytes() == blob, file)
        print(file, digest(blob))
    if args.register:
        register()



def build_delta(records, bodies_sha, census_sha):
    source, proof = REL+'/bodies.bin', REL+'/census.json'
    windows = []
    for i, (row, site) in enumerate(zip(records, SITES, strict=True)):
        start, size, key, _ = SITES[site]
        require(row['start'] == start and row['end'] == start+size and row['key'] == key, 'scope')
        windows.append(dict(
            id=WINDOW_PREFIX+format(start, 'x'), component='foundation', dependency='vendored-crates',
            target='node115', start=start, end=start+size, target_body_sha256=row['target_sha256'],
            label=f'serde TaggedSerializer::serialize_newtype_variant (JSON key {key})',
            boundary_basis='Whole .text FDE with matching linked symbol extent, CIE/CFI, no LSDA',
            source_kind='Rust serde/serde_json generic from RE-010 serializer harness',
            source=dict(path=source, encoding='binary', offset=row['source_offset'],
                        body_sha256=row['source_body_sha256']),
            evidence=proof, relocations=dict(path=proof, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, proof: census_sha})


# Shard adapter from RE-005-outcome-eq-4e0a200.
def register():
    require(HERE == ROOT/REL, 'packet path')
    records = json.loads((HERE/'census.json').read_bytes())['records']
    shard_path = ROOT/'research/byte-windows/dep-vendored-crates-06.json'
    index = ROOT/'research/byte-windows.json'
    # Use the existing registrar with the owning shard as its inline list.
    # First check overlaps against the complete live index.
    for w in load_registry(ROOT)['windows']:
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX):
            for row in records:
                require(w['end'] <= row['start'] or w['start'] >= row['end'], w['id'])
    shard = json.loads(shard_path.read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        scratch = Path(tmp)
        folder = scratch/REL
        folder.mkdir(parents=True)
        for name in ('census.py', 'census.json', 'bodies.bin'):
            (folder/name).symlink_to(HERE/name)
        path = scratch/'research/byte-windows.json'
        path.write_text(json.dumps(dict(shard, evidence_sha256={}), sort_keys=True))
        previous = register_census_delta.ROOT
        try:
            register_census_delta.ROOT = scratch
            register_census_delta.register(folder)
        finally:
            register_census_delta.ROOT = previous
        result = json.loads(path.read_bytes())
    shard['windows'] = result['windows']
    shard_path.write_text(json.dumps(shard, separators=(',', ':'), ensure_ascii=False, sort_keys=True)+'\n')
    pins = json.loads(index.read_bytes())['evidence_sha256']
    replace_windows(ROOT, {}, {**pins, **result['evidence_sha256']})


if __name__ == '__main__':
    main()
