"""Static #115 metered channels. Keep object bytes and every actual RELA."""
import argparse
from bisect import bisect_right
import csv
import io
import json
from pathlib import Path
import runpy
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
STAR = P.parent/'RE-001-node115-residual-star-collect'
SERVER = P.parent/'RE-008-node115-server-queues'
shared = runpy.run_path(str(STAR/'check.py'))
bp, lib, digest, SHA = (shared[k] for k in ('bp', 'lib', 'digest', 'SHA'))
prior = runpy.run_path(str(SERVER/'compare.py'))
CASES = {0x2cee240+i*0x210: row[:5] for i, row in enumerate(prior['QUEUES'])}
CASES.update({
    0x2cef0b0: ('node stream connection', 8, 0x2c89a60, 0x2c88f60, 0x2c90640),
    0x2cef2c0: ('timed node stream connection', 24, 0x2c8da50, 0x2c8d820, 0x2c91df0),
    0x2cef4d0: ('timed client block or tx', 32, 0x2c8d170, 0x2c8cdb0, 0x2c91b60),
    0x2cef6e0: ('client block or tx', 16, 0x2c87ba0, 0x2c87830, 0x2c8fe60),
})
STREAM = 0x2cef0b0
GOT = {0x64df480: 0x6355830, 0x64df590: 0x63577f0, 0x64df490: 0x141e251,
       0x64df4c0: 0x1680cab}


def code(data, frames, a):
    return data[a-4096:frames[a]['end']-4096]


def callers(data, frames, relative):
    starts = sorted(frames)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    paths = {}

    def instructions(pc):
        a = starts[bisect_right(starts, pc)-1]
        if a not in paths:
            paths[a] = list(md.disasm(code(data, frames, a), a))
        return a, paths[a]

    def edge(pc, dest, label=None, distance=3):
        a, ins = instructions(pc)
        j, = [n for n, i in enumerate(ins) if i.address == pc]
        call = ins[j]
        if not (call.mnemonic == 'call' and call.op_str == hex(dest)):
            raise AssertionError()
        args = ins[j-distance:j]
        evidence = dict(parent=a, site=pc, destination=dest,
                        instructions=data[args[0].address-4096:pc+5-4096].hex())
        if label:
            lea = args[0]
            loc = lea.address+lea.size+lea.disp
            if not (lea.bytes[:3] == b'\x48\x8d\x35' and data[loc:loc+len(label)] == label.encode()):
                raise AssertionError()
            if not (args[2].bytes == b'\xba'+struct.pack('<I', len(label))):
                raise AssertionError()
            evidence.update(name=label, name_va=loc)
        if dest >= STREAM and dest in CASES:
            if not (any(i.bytes == b'\xb9\x88\x13\0\0' for i in args)):
                raise AssertionError()
        return evidence

    incoming = []
    for n, row in enumerate(prior['QUEUES']):
        for pc in row[5:]:
            incoming.append(edge(pc, 0x2cee240+n*0x210, row[0], 4 if n == 3 else 3))
    for pc in (0x2af5417, 0x2cc1890):
        incoming.append(edge(pc, 0x2cee660, 'nv stream execution state'))
    for pc in (0x2af53aa, 0x2cc1827):
        incoming.append(edge(pc, 0x2cef6e0, 'nv stream client block or tx', 4))

    # Both builders install a poll vtable. Both poll bodies cite channel.rs:20:33.
    result = []
    if not (relative[0x6451b10] == 0x430aa0 and data[0x430aa0:0x430ab3] == b'node/src/channel.rs'):
        raise AssertionError()
    if not (struct.unpack_from('<QII', data, 0x6451b10-8192+8) == (19, 20, 33)):
        raise AssertionError()
    for builder, callers_, label, timed, direct, vsite, vt, poll, send, recv in [
        (0x2e06ac0, (0x2ace102, 0x2ad211e), 'node_stream_connection', 0x2cef2c0, 0x2cef0b0,
         0x2e06caa, 0x6451ab8, 0x2e075f0, 0x2cee110, 0x2cddeb0),
        (0x2e06e40, (0x2af0b57, 0x2cbc15c), 'client block or tx', 0x2cef4d0, 0x2cef6e0,
         0x2e0702a, 0x6451ad8, 0x2e071c0, 0x2ced920, 0x2ce0f40),
    ]:
        incoming.extend([edge(builder+0x33, timed, distance=2), edge(builder+0x92, direct)])
        _, ins = instructions(builder)
        lea, = [i for i in ins if i.address == vsite]
        if not (lea.mnemonic == 'lea' and lea.address+lea.size+lea.disp == vt):
            raise AssertionError()
        if not (relative[vt+24] == poll):
            raise AssertionError()
        _, worker = instructions(poll)
        if not (any(i.mnemonic == 'lea' and i.address+i.size+i.disp == 0x6451b10 for i in worker)):
            raise AssertionError()
        for dest in (send, recv):
            if not (any(i.mnemonic == 'call' and i.op_str == hex(dest) for i in worker)):
                raise AssertionError()
        result.append(dict(sites=[edge(pc, builder, label, 4) for pc in callers_], table=vt,
                           table_lea=lea.bytes.hex(), poll=poll, send=send, receive=recv))
    if not (len(incoming) == 22 and {i['destination'] for i in incoming} == set(CASES)):
        raise AssertionError()
    return dict(calls=incoming, forwarders=result)


def objects(folder):
    found = {}
    for path, stem, offset in [(folder, '4pair17', 37), (folder/'server', '5fixed17', 32)]:
        f, = path.glob('channels.channels*.rcgu.o')
        e = ELFFile(io.BytesIO(f.read_bytes()))
        syms = {s.name: s for s in e.get_section_by_name('.symtab').iter_symbols()
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC'}
        for name, s in syms.items():
            if stem not in name:
                continue
            body, refs = shared['extract'](e, s)
            block, = struct.unpack_from('<I', body, offset)
            keys = [a for a, (_, width, *_) in CASES.items()
                    if (a >= STREAM) == (offset == 37) and block == 32*(width+1)]
            if len(keys) == 2:
                if not (keys == [0x2ceea80, 0x2ceeea0]):
                    raise AssertionError()
                rx, = [r['symbol'] for r in refs if 'UnboundedReceiver' in r['symbol']]
                if not (('messages..Words' in rx) != ('$LP$u64' in rx)):
                    raise AssertionError()
                keys = [keys[int('$LP$u64' in rx)]]
            a, = keys
            if not (a not in found):
                raise AssertionError()
            found[a] = (e, s, body, refs, syms)
    if not (set(found) == set(CASES)):
        raise AssertionError()
    return found


def measure(data, elf, frames, folder, baseline):
    rows, blob = [], b''
    built = objects(folder)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    good = lib['qualified']
    for a, (label, width, rx, tx, arc) in CASES.items():
        e, sym, body, refs, syms = built[a]
        target = code(data, frames, a)
        if not (len(body) == len(target) == (517 if a >= STREAM else 514)):
            raise AssertionError()
        error = ('handle_alloc_error', 0x64df490)
        malloc = ('_rjem_malloc', 0x64df480)
        panic = ('panic_in_cleanup', 0x64df4c0)
        edges = [malloc, ('_rjem_mallocx', 0x64df590), ('memcpy', 0x64df508), malloc,
                 error, error, error, ('UnboundedReceiver', rx), ('UnboundedSender', tx),
                 panic, ('ArcInner', arc), ('_Unwind_Resume', 0x63f0a50), panic]
        calls = [i for i in md.disasm(target, a) if i.mnemonic == 'call']
        helpers = []
        for call, ref, (stem, addr) in zip(calls, refs, edges, strict=True):
            kind = 9 if addr in GOT or addr == 0x64df508 else 4
            if not (stem in ref['symbol'] and (ref['type'], ref['addend']) == (kind, -4)):
                raise AssertionError()
            if not (call.address+call.size == a+ref['offset']+4):
                raise AssertionError()
            if not (call.bytes[:-4] == (b'\xff\x15' if kind == 9 else b'\xe8')):
                raise AssertionError()
            ref['expected'] = addr
            if addr in (rx, tx, arc):
                helper = syms[ref['symbol'].removeprefix('.text.')]
                x, rel = shared['extract'](e, helper)
                y = code(data, frames, addr)
                record = dict(start=addr, source_size=len(x), target_size=len(y),
                              source_sha256=digest(x), target_sha256=digest(y))
                if len(x) == len(y):
                    record.update(comparison=bp.compare(x, y, rel), relocations=rel)
                helpers.append(record)
        if not (good(a, body, target, refs)):
            raise AssertionError()
        if not (not good(a, body, target[:-1], refs)):
            raise AssertionError()
        if not (not good(a+1, body, target, refs)):
            raise AssertionError()
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            if not (not good(a, body, bad, refs)):
                raise AssertionError()
        for other in CASES:
            if a != other:
                if not (not good(other, body, code(data, frames, other), refs)):
                    raise AssertionError()

        # Keep the original baseline object and its own RELAs separate.
        be, bs, old, oldrefs, _ = baseline[a]
        control = dict(symbol=bs.name, size=len(old), sha256=digest(old), body_hex=old.hex(),
                       relocations=oldrefs, unwind=lib['object_unwind'](be, bs))
        if a >= STREAM:
            if not (len(old) == 484):
                raise AssertionError()
        else:
            if not (len(old) == len(target)):
                raise AssertionError()
            control['comparison'] = bp.compare(old, target, oldrefs)
            if not (not control['comparison']['relocation_qualified']):
                raise AssertionError()
            omitted = {j for r in oldrefs for j in range(r['offset'], r['offset']+4)}
            diff = [i for i, (l, r) in enumerate(zip(old, target)) if l != r and i not in omitted]
            if not (len(diff) == 32):
                raise AssertionError()
            control['diff_outside_rela'] = diff
        compiled = lib['object_unwind'](e, sym)
        if not (len(bytes.fromhex(compiled['lsda_hex'])) == 52):
            raise AssertionError()
        unwind = lib['check_unwind'](data, elf, frames[a], compiled)
        rows.append(dict(start=a, end=frames[a]['end'], fde=frames[a], name=label, width=width,
                         symbol=sym.name, source_offset=len(blob), source_body_sha256=digest(body),
                         target_body_sha256=digest(target), comparison=bp.compare(body, target, refs),
                         relocations=refs, helpers=helpers, unwind=unwind, unmodified_tokio=control))
        blob += body
    if not (len({r['symbol'] for r in rows}) == 11):
        raise AssertionError()
    if not (built[0x2ceea80][2] == built[0x2ceeea0][2]):
        raise AssertionError()
    if not (built[0x2ceea80][3] != built[0x2ceeea0][3]):
        raise AssertionError()
    return rows, blob


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    if not (digest(data) == SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(data))
    section = elf.get_section_by_name('.text')
    if not (section['sh_addr']-section['sh_offset'] == 4096):
        raise AssertionError()
    if not (list(elf.address_offsets(0x6451b10, 24)) == [0x6451b10-8192]):
        raise AssertionError()
    frames = {f['start']: f for f in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in rela.iter_relocations() if r['r_info_type'] == 8}
    if not (all(relative[k] == v for k, v in GOT.items())):
        raise AssertionError()
    copy, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64df508]
    if not ((copy['r_info_type'], copy['r_addend']) == (6, 0)):
        raise AssertionError()
    if not (elf.get_section(rela['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy'):
        raise AssertionError()
    lib['check_unwind_slots'](elf, data, relative)
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    with path.open() as f:
        ledger = {r[0]: r for r in csv.reader(f, delimiter='\t')}
    for a in CASES:
        row = ledger[hex(a)]
        if not (not row[-1] and (int(row[1], 16), int(row[3], 16)) == (frames[a]['end'], frames[a]['lsda'])):
            raise AssertionError()
    context = callers(data, frames, relative)
    base = objects(root/'baseline')
    rows, blob = measure(data, elf, frames, root/'first', base)
    if not ((rows, blob) == measure(data, elf, frames, root/'repeat', base)):
        raise AssertionError()
    files = [P/'build.sh', P/'channels.rs', SERVER/'compare.py', STAR/'check.py',
             P.parent/'RE-001-node115-residual-collection-drops/check.py',
             P.parent/'RE-008-node115-consensus-identity-batch-17/source/messages.rs',
             P.parent/'RE-008-node115-consensus-links-drop-bytes/Cargo.lock']
    return dict(target_sha256=SHA, records=rows, context=context,
                relative_slots={hex(k): v for k, v in GOT.items()},
                sources={str(f): digest(f.read_bytes()) for f in files}), blob


def register(doc, files):
    ev = str(P/'comparison.json')
    existing = bp.load_registry(Path.cwd())['windows']
    windows = []
    for i, r in enumerate(doc['records']):
        a = r['start']
        key = f'node115-residual-stream-channels-{a:x}'
        for w in existing:
            if w['target'] == 'node115' and a < w['end'] and r['end'] > w['start']:
                if not (w['id'] == key):
                    raise AssertionError()
        windows.append(dict(
            id=key, component='transport', target='node115', start=a, end=r['end'],
            label=f"Metered channel constructor for {r['name']}, {r['width']}-byte payload probe ({a:#x})",
            target_body_sha256=r['target_body_sha256'],
            source=dict(path=str(P/'bodies.bin'), encoding='binary', offset=r['source_offset'],
                        body_sha256=r['source_body_sha256']),
            source_kind='Independent Rust 1.95.0 ThinLTO, metered channels with Tokio 1.53.1 OOM call adaptation',
            boundary_basis='Complete node #115 FDE and equal-length STT_FUNC with matching CFI',
            evidence=ev, relocations=dict(path=ev, pointer=['records', i, 'relocations'])))
    for f, b in files.items():
        f.write_bytes(b)
    shard = Path('research/byte-windows/fp-transport.json')
    pretty = shard.read_text().startswith('{\n  ')
    lib['upsert_windows'](windows, shard=str(shard),
                          evidence={str(f): digest(b) for f, b in files.items()})
    if pretty:
        shard.write_text(json.dumps(json.loads(shard.read_bytes()), indent=2)+'\n')


if __name__ == '__main__':
    if not (__debug__):
        raise AssertionError()
    ap = argparse.ArgumentParser()
    ap.add_argument('root', type=Path)
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    doc, blob = check(args.root)
    files = {P/'comparison.json': (json.dumps(doc, indent=2)+'\n').encode(), P/'bodies.bin': blob}
    if args.register:
        register(doc, files)
    else:
        for f, b in files.items():
            if not (f.read_bytes() == b):
                raise AssertionError()
    print(bp.summarize([r['comparison'] for r in doc['records']]))
