"""Complete the five open call bindings of the owned #115 blocking wrapper."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
P = HERE.parent / 'RE-012-node115-whole-transport-proof'
proof = runpy.run_path(str(P / 'check.py'))
v = proof['v']
unwind = runpy.run_path(str(HERE.parent / 'RE-001-node115-residual-collection-drops/check.py'))
from abci_greeting_115 import eh_frame_records, sections

START = 0x4e47900
END = 0x4e47c9f
APPLY = 0x4fcac10
require = v.require
sha = proof['sha']


def anchors(im, frames):
    # Prior placed helper bodies are search keys only. Exclude the wrapper.
    text = im.named['.text']
    lo = text['address']
    hi = lo + text['size']
    regions = [(lo, v.read(im, lo, START-lo)), (END, v.read(im, END, hi-END))]
    results = {}
    for role, packet, file, offset, length, digest in [
        ('scheduler', 'RE-002-node115-foundation-scheduler-setup', 'placed.bin', 30394, 1169,
         'aeeef057fab0f941dda9559df4bef3b2a4949bf03e5d2f7b54ecc3cccc6c8047'),
        ('capture', 'RE-002-node115-hashbrown-wave20-glue-link', 'linked-code.bin', 21472, 192,
         'ad8ced2d626855699803a2d8f1bbce0fa022b1d7d8a0255c7234c5b1382299b3'),
        ('nested', 'RE-009-node115-abci-group-placement', 'linked.bin', 5226, 226,
         '3481b41a1aab9ccb69917f328798030b4e2705ae8b599b59d95eb004b9810fa6'),
    ]:
        body = (HERE.parent / packet / file).read_bytes()[offset:offset+length]
        require(len(body) == length and sha(body) == digest, role)
        hits = []
        for start, region in regions:
            pos = region.find(body)
            while pos >= 0:
                hits.append(start+pos)
                pos = region.find(body, pos+1)
        address, = hits
        require(frames[address]['end'] == address+length, 'helper extent')
        results[role] = dict(start=address, length=length, packet=packet, file=file,
                             offset=offset, sha256=digest)
    return results


def worker(im, frames, nested):
    # Preselect E8 hits, then require actual instruction boundaries.
    candidates = []
    for start, fde in frames.items():
        if start < END and START < fde['end']:
            continue
        code = v.read(im, start, fde['end']-start)
        targets = [start+m.start()+5+struct.unpack_from('<i', code, m.start()+1)[0]
                   for m in re.finditer(b'\xe8', code) if m.start()+5 <= len(code)]
        if APPLY not in targets and not (len(code) == 2613 and targets.count(nested) >= 2):
            continue
        ins = proof['decode'](code, start)
        candidates.append(dict(start=start, end=fde['end'], apply=proof['direct'](ins, APPLY),
                               cleanup=proof['direct'](ins, nested)))
    chosen, = [r['start'] for r in candidates if len(r['apply']) == len(r['cleanup']) == 2]
    require(any(len(r['cleanup']) == 2 and not r['apply'] for r in candidates), 'sibling control')
    return chosen, candidates


def extract(directory):
    found = []
    for path in directory.glob('driver.*blocking*.o'):
        obj = v.Object(path)
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for name, sec, pos, size, kind in obj.symbols:
            if not name.startswith('_ZN8blocking20maybe_block_in_place') or size != END-START:
                continue
            require(kind == 2 and pos == 0 and len(obj.data[sec]) == size, 'complete STT_FUNC')
            sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(name)
            refs = [dict(offset=o, kind=k, addend=a, symbol=re.sub(r'\.llvm\.[0-9]+$', '', s[0]))
                    for o, k, a, s in obj.rela(sec)]
            found.append((obj.data[sec], refs, unwind['object_unwind'](elf, sym)))
    result, = found
    return result


def place(code, refs, destinations):
    slots = {'scheduler': '14with_scheduler', 'worker': '17worker_scope_sret',
             'capture': 'blocking..owned..'}
    v.IE_TO_LE_OPCODES[bytes.fromhex('4c8b25')] = bytes.fromhex('49c7c4')
    keys, names, shared, calls = [], {}, [], []
    for r, role in zip(refs, proof['ROLES'], strict=True):
        if role not in slots:
            shared.append(r)
            keys.append(role)
            continue
        off = r['offset']
        name = r['symbol']
        require(r['kind'] == 4 and r['addend'] == -4 and slots[role] in name
                and code[off-1:off+4] == b'\xe8\0\0\0\0', 'call relocation')
        require(names.setdefault(role, name) == name, 'inconsistent symbol')
        calls.append((off, role))
    placed, masks, _ = v.place_body(code, shared, keys, START, destinations)
    require(not masks and len(calls) == 5 and len(shared) == 29, 'field count')
    data = bytearray(placed)
    for off, role in calls:
        struct.pack_into('<i', data, off, destinations[role]-(START+off+4))
    return bytes(data)


def register(report):
    spec = importlib.util.spec_from_file_location(
        'forwarders', HERE.parent / 'RE-012-node115-channel-forwarder-workers/rebuild.py')
    reg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reg)
    reg.PACKET = reg.LINK.PACKET = HERE
    reg.LINK.REL = HERE.relative_to(ROOT).as_posix()
    reg.LINK.ID = 'transport-owned-lock'
    reg.LINK.FUNCTIONS = {'owned': (START, 'Owned rw_lock blocking dispatch, 34 placed fields')}
    reg.SHARD = ROOT / 'research/byte-windows/fp-transport.json'
    pretty = reg.SHARD.read_text(encoding="utf-8").startswith('{\n  "schema_version"')
    reg.register(report)
    if pretty:
        reg.SHARD.write_text(json.dumps(json.loads(reg.SHARD.read_text(encoding="utf-8")), indent=2)+'\n', encoding="utf-8")


def run(args):
    im = v.load_image()
    require(sha(im.blob) == v.TARGET_SHA256, 'target')
    frames = {f['start']: f for f in eh_frame_records(im.blob, sections(im.blob))[1]}
    require(frames[START]['end'] == END and APPLY in frames, 'FDE boundaries')
    prior = anchors(im, frames)
    resolver = v.resolve_zero_peeking_addresses
    resolver.__globals__['RWLOCK_LOC'] = ('net_utils/src/rw_lock.rs', 130, 37)
    dest, origin = resolver(im)
    dest.update({role: r['start'] for role, r in prior.items()})
    dest['worker'], candidates = worker(im, frames, dest['nested'])
    require(args.first.resolve() != args.second.resolve(), 'distinct build directories')
    code, refs, cfi = extract(args.first)
    require((code, refs, cfi) == extract(args.second), 'repeat build')
    placed = place(code, refs, dest)
    target, table = proof['extent'](im, START)
    require(placed == target and table == frames[START]['lsda'], 'placement or table')
    elf = ELFFile(io.BytesIO(im.blob))
    unwind['check_unwind_slots'](elf, im.blob, im.relative())
    info = unwind['check_unwind'](im.blob, elf, frames[START], cfi)
    require(len(bytes.fromhex(info['lsda_hex'])) == 92, 'LSDA extent')
    for r, role in zip(refs, proof['ROLES'], strict=True):
        r.update(role=role, destination=dest[role])
        if r['kind'] == 22:
            r['relaxation'] = 'gottpoff-ie-le'
        if r['kind'] == 9:
            r['slot_value'] = im.relative()[dest[role]]
        # One wrong destination per role must spoil the complete comparison.
        require(place(code, refs, dict(dest, **{role: dest[role]+1})) != target, 'wrong destination')
    raw = v.bp.compare(code, target, refs)
    require(raw['relocation_qualified'], 'unlinked bytes')
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        require(not v.bp.compare(placed, bad, [])['raw_equal'], 'placed corruption')
    row = dict(function='owned', component='transport', start=START, end=END,
               target_body_sha256=sha(target), source_offset=0, source_body_sha256=sha(placed),
               relocations=[], comparison=v.bp.compare(placed, target, []),
               unlinked_hex=code.hex(), unlinked_comparison=raw, compiler_fields=refs,
               frame=frames[START], unwind=info)
    report = dict(target_sha256=v.TARGET_SHA256, records=[row], held_out=origin,
                  helpers=prior, worker_candidates=candidates)
    for name, content in [('records.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()),
                          ('rebuilt.bin', placed)]:
        if args.write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
    print('node115', v.TARGET_SHA256)
    print('worker candidates', [(hex(r['start']), len(r['apply']), len(r['cleanup'])) for r in candidates])
    print('scheduler worker capture', *(hex(dest[k]) for k in ('scheduler', 'worker', 'capture')))
    print(hex(START), 'two builds, unlinked', raw['raw_equal_bytes'], 'of', len(code),
          'equal outside compiler fields', raw['equal_non_relocation_bytes'], 'of', raw['non_relocation_bytes'])
    print('placed', len(placed), 'of', len(target), 'fields', len(refs), 'masks 0, CFI equal, LSDA 92')
    print('rejected', len(target), 'byte flips and', len(set(proof['ROLES'])), 'incorrect role addresses')
    if args.register:
        register(report)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('first', type=Path)
    parser.add_argument('second', type=Path)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    run(parser.parse_args())
