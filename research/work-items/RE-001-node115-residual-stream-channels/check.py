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


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 | Metered channels in the unowned residual', '', 'Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Reference tree feaa4e91e0. Static ELF VAs with exclusive ends.', 'The question is whether one metered unbounded queue model explains', 'both the delayed stream builders and the seven fixed-limit constructors', 'left unmatched in [the earlier comparison](../RE-008-node115-server-queues/README.md).', '', '## Observations and attribution', '', 'Each function returns 72 bytes. Both halves receive the same channel', 'pointer, counter pointer and string slice. Only the first half receives', 'the additional word at +32. The first seven store 5000 directly. The', 'other four store the fourth argument, with 5000 supplied by the callers', 'checked here. The first allocation is followed by 32 zero bytes at the', 'end of the block. The next allocation requests 512 bytes with flag 7,', 'then the last requests 24 bytes. Both shared objects start with counts', 'of one, and a locked increment checks for overflow on each clone.', '', '| Start | End | Caller label or inferred role | Block | Item |', '| --- | --- | --- | ---: | ---: |', '| 0x2cee240 | 0x2cee442 | external tx | 800 | 24 |', '| 0x2cee450 | 0x2cee652 | override fraction | 288 | 8 |', '| 0x2cee660 | 0x2cee862 | execution state and nv stream execution state | 5664 | 176 |', '| 0x2cee870 | 0x2ceea72 | in msg | 2080 | 64 |', '| 0x2ceea80 | 0x2ceec82 | abci digest | 1312 | 40 |', '| 0x2ceec90 | 0x2ceee92 | out msg | 12064 | 376 |', '| 0x2ceeea0 | 0x2cef0a2 | l1 hash | 1312 | 40 |', '| 0x2cef0b0 | 0x2cef2b5 | node_stream_connection, direct | 288 | 8 |', '| 0x2cef2c0 | 0x2cef4c5 | node_stream_connection, timed | 800 | 24 |', '| 0x2cef4d0 | 0x2cef6d5 | client block or tx, timed | 1056 | 32 |', '| 0x2cef6e0 | 0x2cef8e5 | client block or tx, direct and nv stream client block or tx | 544 | 16 |', '', 'The checker decodes 22 calls from containing FDEs and four calls into the', 'two builders. The consensus server pair 0x2af0660 and 0x2cbbbe0 supplies', 'the seven labels in each copy. Sites 0x2af5417 and 0x2cc1890 also use', '0x2cee660. The replay paths at 0x2af53aa and 0x2cc1827 use 0x2cef6e0.', 'The two builders 0x2e06ac0 and 0x2e06e40 each call the timed constructor', 'at +0x33 and the direct one at +0x92. Their vtable references lead through', '0x6451ab8 and 0x6451ad8 to polls 0x2e075f0 and 0x2e071c0. Both cite', '`node/src/channel.rs` line 20 column 33 through 0x6451b10. They call', 'send at 0x2cee110 and 0x2ced920 respectively. These paths agree with', '[the forwarder study](../RE-008-lu-unfold-channel-115/README.md).', '', 'I assign the constructors to transport, following the', '[net_utils channel model](../RE-012-node115-channel-forwarder-workers/probe/net_utils/src/channel.rs)', 'and the transport entries for both sends. The metering, name and', "limit fields are first-party work around Tokio. The caller's source", "location identifies the worker. It does not prove the constructor's", 'original path. The item sizes follow from 32 slots plus 32 bytes of', 'metadata in Tokio. The extra 16 bytes agree with a 12-byte timestamp', 'and alignment. Item types, the meaning of the limit, the counter type', 'and original source names remain inferred.', '', '## Compiler experiment', '', '[channels.rs](channels.rs) roots a pair of Rust constructors and users', "of the sender and receiver drops. The server build uses the repository's", 'batch 17 message layouts and LLVM import limit 500. The stream build uses', 'one and two pointer layouts with an inline threshold of 800. These are', 'probe settings. Neither claims the release build flags.', '', 'With stock Tokio 1.53.1 the four stream objects are 484 bytes each.', 'The seven server objects have the right length but differ in 32 bytes', 'each outside RELA, including branches to allocation failures. The', '[build](build.sh) checks the locked archive hash and changes only the', 'expression in a temporary MIT-licensed Tokio copy that calls', '`handle_alloc_error` on a failed block allocation. A local typed function', 'pointer invokes that same handler with the same Layout. This changes', "the compiler's branch hint and cold code placement. No custom IR,", 'assembly, byte edits or target-derived placement enter the build.', 'This is a source-level code generation hypothesis. It does not establish', 'a private Tokio fork. An earlier separate helper probe retained a distinct', 'GOT symbol for the handler and was discarded.', '', 'The adapted objects put channel and counter failures before the trap', 'and the block failure after it. The seven fixed constructors use failure', 'offsets +0x18e, +0x1a0 and +0x1b2, and the four variable ones use', '+0x191, +0x1a3 and +0x1b5. Each call now uses the same handler symbol.', 'Two builds agree on all eleven compiler functions and their RELAs,', 'FDEs and exception tables.', '', '## Comparison and gaps', '', '[bodies.bin](bodies.bin) contains the unchanged STT_FUNC bytes.', '[comparison.json](comparison.json) retains source and target hashes,', 'call instructions, helper measurements, baseline bytes, differences,', 'unwind bytes and 143 displacement records. Across 11 complete S3 rows,', '5,100 of 5,666 bytes agree raw. All 5,094 bytes outside 572 bytes of', 'four-byte GOTPCREL or PLT32 fields agree. Each RELA has addend -4 and', 'each target operand must land at the specified slot or direct address.', 'GOT relative bindings, memcpy and unwind import names are checked.', 'All CFI bytes beyond the FDE placement fields and all eleven 52-byte', 'LSDAs agree. Tests reject a one-byte truncation, a shifted VA, each', 'individual byte with its low bit flipped and all cross-function swaps.', '', 'The two 40-byte cases have equal pre-link code but distinct compiled', 'symbols, receiver and sender RELAs, target FDEs and caller labels. They', 'share the ArcInner cleanup 0x2c8f050. The Words and tuple stand-ins', 'follow the earlier model. Calling them in the opposite order would', 'fail the recorded cleanup bindings. The original Rust types cannot be', 'identified from these bytes alone.', '', 'No helper credit. The receiver and sender drops differ in size. ArcInner', 'controls at 0x2c8dca0, 0x2c8ae20 and 0x2c8f050 agree outside RELA but', 'their callees remain unchecked here. Seven other ArcInner bodies differ', 'in size. Allocator and import implementations, personality resolution,', 'the rest of the vtables, indirect callers and whole-program layout remain', 'open. No raw-equal bodies, runtime claim or gate change. Next, test the', 'short receiver drops using separately rooted channel close and drain paths.', '', '## Reproduce', '', 'From the repository root on Linux x86-64 with Rust and Cargo 1.95.0,', 'Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Only the locked', 'dependency fetch needs network access. No target or probe is executed.', '', '```sh', 'p=research/work-items/RE-001-node115-residual-stream-channels', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-links-drop-bytes/Cargo.toml', 'bash "$p/build.sh" work/replay-stream-channels', 'python3 "$p/check.py" work/replay-stream-channels', 'objdump -d -Mintel --start-address=0x2cee240 --stop-address=0x2cef8e5 artifacts/node/115/hl-node', 'objdump -drC work/replay-stream-channels/first/channels.channels*.rcgu.o', '```', '', 'For registration use the same checker with `--register`, then `make catalogue`.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['3a66f8384f28a6406d01c57e212100ef495441b81d4762330fdfb36621d0011b  README.md', 'ad5670757ebfc0f45b8ce6822f69d83b22a7dcb86f7207e59729aba9b6681a9f  build.sh', '54facaa7a1a80c16cfcd3c58240124b96d258159c651d2049dda756a738fba13  channels.rs', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '8317b4e18d42cfc55ebe5dc6d888025a3e2a642503ba077896af12ff23822fd9  comparison.json', '6e7f9b8976536fce18baa56168906f678a4b911d2507fb69af8fc263cca05177  bodies.bin']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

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
        assert call.mnemonic == 'call' and call.op_str == hex(dest)
        args = ins[j-distance:j]
        evidence = dict(parent=a, site=pc, destination=dest,
                        instructions=data[args[0].address-4096:pc+5-4096].hex())
        if label:
            lea = args[0]
            loc = lea.address+lea.size+lea.disp
            assert lea.bytes[:3] == b'\x48\x8d\x35' and data[loc:loc+len(label)] == label.encode()
            assert args[2].bytes == b'\xba'+struct.pack('<I', len(label))
            evidence.update(name=label, name_va=loc)
        if dest >= STREAM and dest in CASES:
            assert any(i.bytes == b'\xb9\x88\x13\0\0' for i in args)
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
    assert relative[0x6451b10] == 0x430aa0 and data[0x430aa0:0x430ab3] == b'node/src/channel.rs'
    assert struct.unpack_from('<QII', data, 0x6451b10-8192+8) == (19, 20, 33)
    for builder, callers_, label, timed, direct, vsite, vt, poll, send, recv in [
        (0x2e06ac0, (0x2ace102, 0x2ad211e), 'node_stream_connection', 0x2cef2c0, 0x2cef0b0,
         0x2e06caa, 0x6451ab8, 0x2e075f0, 0x2cee110, 0x2cddeb0),
        (0x2e06e40, (0x2af0b57, 0x2cbc15c), 'client block or tx', 0x2cef4d0, 0x2cef6e0,
         0x2e0702a, 0x6451ad8, 0x2e071c0, 0x2ced920, 0x2ce0f40),
    ]:
        incoming.extend([edge(builder+0x33, timed, distance=2), edge(builder+0x92, direct)])
        _, ins = instructions(builder)
        lea, = [i for i in ins if i.address == vsite]
        assert lea.mnemonic == 'lea' and lea.address+lea.size+lea.disp == vt
        assert relative[vt+24] == poll
        _, worker = instructions(poll)
        assert any(i.mnemonic == 'lea' and i.address+i.size+i.disp == 0x6451b10 for i in worker)
        for dest in (send, recv):
            assert any(i.mnemonic == 'call' and i.op_str == hex(dest) for i in worker)
        result.append(dict(sites=[edge(pc, builder, label, 4) for pc in callers_], table=vt,
                           table_lea=lea.bytes.hex(), poll=poll, send=send, receive=recv))
    assert len(incoming) == 22 and {i['destination'] for i in incoming} == set(CASES)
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
                assert keys == [0x2ceea80, 0x2ceeea0]
                rx, = [r['symbol'] for r in refs if 'UnboundedReceiver' in r['symbol']]
                assert ('messages..Words' in rx) != ('$LP$u64' in rx)
                keys = [keys[int('$LP$u64' in rx)]]
            a, = keys
            assert a not in found
            found[a] = (e, s, body, refs, syms)
    assert set(found) == set(CASES)
    return found


def measure(data, elf, frames, folder, baseline):
    rows, blob = [], b''
    built = objects(folder)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    good = lib['qualified']
    for a, (label, width, rx, tx, arc) in CASES.items():
        e, sym, body, refs, syms = built[a]
        target = code(data, frames, a)
        assert len(body) == len(target) == (517 if a >= STREAM else 514)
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
            assert stem in ref['symbol'] and (ref['type'], ref['addend']) == (kind, -4)
            assert call.address+call.size == a+ref['offset']+4
            assert call.bytes[:-4] == (b'\xff\x15' if kind == 9 else b'\xe8')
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
        assert good(a, body, target, refs)
        assert not good(a, body, target[:-1], refs)
        assert not good(a+1, body, target, refs)
        for i in range(len(target)):
            bad = bytearray(target)
            bad[i] ^= 1
            assert not good(a, body, bad, refs)
        for other in CASES:
            if a != other:
                assert not good(other, body, code(data, frames, other), refs)

        # Keep the original baseline object and its own RELAs separate.
        be, bs, old, oldrefs, _ = baseline[a]
        control = dict(symbol=bs.name, size=len(old), sha256=digest(old), body_hex=old.hex(),
                       relocations=oldrefs, unwind=lib['object_unwind'](be, bs))
        if a >= STREAM:
            assert len(old) == 484
        else:
            assert len(old) == len(target)
            control['comparison'] = bp.compare(old, target, oldrefs)
            assert not control['comparison']['relocation_qualified']
            omitted = {j for r in oldrefs for j in range(r['offset'], r['offset']+4)}
            diff = [i for i, (l, r) in enumerate(zip(old, target)) if l != r and i not in omitted]
            assert len(diff) == 32
            control['diff_outside_rela'] = diff
        compiled = lib['object_unwind'](e, sym)
        assert len(bytes.fromhex(compiled['lsda_hex'])) == 52
        unwind = lib['check_unwind'](data, elf, frames[a], compiled)
        rows.append(dict(start=a, end=frames[a]['end'], fde=frames[a], name=label, width=width,
                         symbol=sym.name, source_offset=len(blob), source_body_sha256=digest(body),
                         target_body_sha256=digest(target), comparison=bp.compare(body, target, refs),
                         relocations=refs, helpers=helpers, unwind=unwind, unmodified_tokio=control))
        blob += body
    assert len({r['symbol'] for r in rows}) == 11
    assert built[0x2ceea80][2] == built[0x2ceeea0][2]
    assert built[0x2ceea80][3] != built[0x2ceeea0][3]
    return rows, blob


def check(root):
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    section = elf.get_section_by_name('.text')
    assert section['sh_addr']-section['sh_offset'] == 4096
    assert list(elf.address_offsets(0x6451b10, 24)) == [0x6451b10-8192]
    frames = {f['start']: f for f in lib['eh_frame_records'](data)[1]}
    rela = elf.get_section_by_name('.rela.dyn')
    relative = {r['r_offset']: r['r_addend'] for r in rela.iter_relocations() if r['r_info_type'] == 8}
    assert all(relative[k] == v for k, v in GOT.items())
    copy, = [r for r in rela.iter_relocations() if r['r_offset'] == 0x64df508]
    assert (copy['r_info_type'], copy['r_addend']) == (6, 0)
    assert elf.get_section(rela['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy'
    lib['check_unwind_slots'](elf, data, relative)
    path = P.parent/'RE-001-node115-fde-residual-ledger-s3/residual.tsv'
    with path.open() as f:
        ledger = {r[0]: r for r in csv.reader(f, delimiter='\t')}
    for a in CASES:
        row = ledger[hex(a)]
        assert not row[-1] and (int(row[1], 16), int(row[3], 16)) == (frames[a]['end'], frames[a]['lsda'])
    context = callers(data, frames, relative)
    base = objects(root/'baseline')
    rows, blob = measure(data, elf, frames, root/'first', base)
    assert (rows, blob) == measure(data, elf, frames, root/'repeat', base)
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
                assert w['id'] == key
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
    from pathlib import Path as _ExactPath
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
        raise AssertionError('MANIFEST.sha256 exact mismatch')
    assert __debug__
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
            assert f.read_bytes() == b
    print(bp.summarize([r['comparison'] for r in doc['records']]))
