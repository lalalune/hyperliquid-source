"""RE-005 #3912. High Hip3DeployAction cleanup, node #115. Static inputs only."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy

import capstone as cs

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items")
LOW = BASE / "RE-005-i3912-hip3-prices-drop"
old = runpy.run_path(str(LOW / "check.py"))
R, U, OBJ, frames, image = (old[k] for k in ("R", "U", "OBJ", "frames", "image"))
from vaults_registry_i3925 import load, upsert_windows

A, B = 0x57aae40, 0x57ab901
CANON = old["DROP"]
READERS = (0x574b570, 0x574e2f0, 0x57546e0, 0x5759b70, 0x57619e0, 0x57741f0,
           0x577b2d0, 0x5780eb0, 0x5794db0)
DEST = {0x3904070: 0x51e4170, 0x3905690: 0x51dcbd0, 0x390b5b0: 0x51dd330,
        0x392d6d0: 0x52499d0, 0x3931430: 0x5248280, 0x3b614f0: 0x57a9660,
        0x3b618a0: 0x57a9a10, 0x3b63e90: 0x57ac0c0, 0x3da65d0: 0x5b4f520,
        0x458b900: 0x585fb50, 0x45913c0: 0x585c2e0}
require = R.require


def callers(symbol):
    parent = BASE / 'RE-010-alt-action-deserializers'
    rows = [r for r in R.unpack(json.loads((parent/'comparison.json').read_bytes()))
            if r['start'] in READERS]
    require(len(rows) == 9, 'readers')
    R.measure(image, rows, (parent/'bodies.bin').read_bytes())
    calls = {}
    for row in rows:
        a = row['start']
        sites = []
        for q, ref in zip(row['relocations'], row['refers'], strict=True):
            if ref != ['symbol', symbol]:
                continue
            p = q['offset']
            require(q['kind'] == 4 and image.at(a+p-1, 1) == b'\xe8' and
                    image.operand(a, p) == A, 'inbound call')
            sites.append(hex(a+p-1))
        require(len(sites) == 4, 'call count')
        calls[hex(a)] = sites
    return calls


def addresses(a):
    """Target-to-target control only. Never use this mask on compiled objects."""
    raw = bytearray(image.body(a))
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    end, out = a, {}
    for ins in decoder.disasm(bytes(raw), a):
        end = ins.address + ins.size
        if (ins.mnemonic in ('call', 'jmp') and ins.operands[0].type == cs.CS_OP_IMM
                and not a <= ins.operands[0].imm < a+len(raw)):
            pos, width = ins.imm_offset, ins.imm_size
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in ins.operands):
            pos, width = ins.disp_offset, ins.disp_size
        else:
            continue
        require(width == 4 and pos+4 == ins.size, 'relative field')
        off = ins.address-a+pos
        out[str(off)] = hex(image.operand(a, off))
        raw[off:off+4] = bytes(4)
    require(end == a+len(raw), 'decode')
    return raw, out


def collect(root, prior, body):
    defs = {}
    for path in sorted(root.glob('*.rcgu.o')):
        if path.read_bytes()[:4] == b'\x7fELF':
            for sym, b, refs in R.read_object(path)[0]:
                defs.setdefault(sym, []).append((path, b, refs))
    name, = [s for s in defs if old['is_drop'](s)]
    (unit, b, refs), = defs[name]
    require(b == body and R.short(name) == prior['symbol'], 'published section')
    record, _ = R.records(image, {A: ((name, b, refs), 'literals')}, b'')
    row, = record
    for key in ('symbol', 'source_body_sha256', 'relocations'):
        require(row[key] == prior[key], key)
    changed = [q['offset'] for q, x, y in zip(row['relocations'],row['refers'],prior['refers'],strict=True)
               if x != y]
    require(changed == [2626,2735], 'wrapped map aliases')
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(unit.read_bytes()), {B-A})
                                   if r[0] == name]
    fr = frames.get(A)
    require(raw == b and fr['fde'] == 0x1374824 and fr['size'] == B-A and len(lsda) == 116
            and U.compare(fr, frames.read, cie, cfi, lsda) == 0, 'unwind')
    helpers = {}
    for q, (kind, symbol) in refs:
        if q['kind'] != 4 or symbol == '_Unwind_Resume':
            continue
        offset = q['offset']
        high = image.operand(A, offset)
        low = image.operand(CANON, offset)
        require(kind == 'symbol' and DEST[low] == high, 'direct target')
        (_, code, fields), = [r for r in defs[symbol] if r[0] == unit] or defs[symbol]
        item = dict(symbol=R.short(symbol), code=code.hex(), relocations=[f for f, _ in fields])
        require(helpers.setdefault(hex(high), item) == item, 'conflicting definitions')
        if offset == 1462:
            require('Hip3StarProxyOperation' in symbol, 'proxy')
            table, = [v for f, (k, v) in fields if f['offset'] == 44 and k == 'table']
            require(table == [57,57,57,65,153,84] and R.refers(image, high, 44, ('table',table)), 'proxy switch')
            require([f['offset'] for f, (k, v) in fields if k == 'symbol' and v == '_rjem_sdallocx']
                    == [107, 186], 'proxy frees')
            item['table'] = table
    return dict(helpers=helpers, refers=row['refers'], cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex(), fde=fr['fde'])


def prior_proxy_length():
    return len(bytes.fromhex(old_doc['edges']['0x3b63e90']['body']))


def compare(row, body):
    target = image.body(A)
    fields = row['relocations']
    stats = R.compare(body, target, fields)
    require(image.ends[A] == B and stats['relocation_qualified'] and
            Counter(f['kind'] for f in fields) == {2:1, 4:23, 9:35}, 'whole body')
    print(hex(A), hex(B), stats['raw_equal_bytes'], 'raw', stats['non_relocation_bytes'], 'fixed')
    calls, offsets = Counter(), {}
    for f, (kind, symbol) in zip(fields, row['refers'], strict=True):
        p = f['offset']
        d = image.operand(A, p)
        require(f['width'] == 4 and f['addend'] == -4 and body[p:p+4] == bytes(4), 'object field')
        if kind == 'table':
            require(p == 33 and d == 0x9317f8 and len(symbol) == 17 and
                    R.refers(image,A,p,(kind,symbol)) and not R.refers(image,A,p,(kind,symbol[::-1])), 'switch')
            print('dispatch', hex(d), symbol)
        elif symbol == '_rjem_sdallocx':
            require(d == 0x64df4a0 and image.pointers[d] == 0x635de30, 'deallocation')
        elif 'panic_in_cleanup' in symbol:
            require(d == 0x64df4c0 and image.pointers[d] == 0x1680cab, 'panic')
        elif symbol == '_Unwind_Resume':
            require(d == 0x63f0a50, 'resume')
        else:
            require(d == DEST[image.operand(CANON,p)] and row['helpers'][hex(d)]['symbol'] == symbol, 'helper')
            calls[d] += 1
        offsets[str(p)] = hex(d)
    require(sum(calls.values()) == 20 and set(calls) == set(DEST.values()), 'coverage')
    qualified = 0
    for low, high in DEST.items():
        x, l = addresses(low)
        y, h = addresses(high)
        require(x == y and l.keys() == h.keys(), 'different helper code')
        helper = row['helpers'][hex(high)]
        src, dst = bytes.fromhex(helper['code']), image.body(high)
        diff = None
        if len(src) == len(dst):
            diff = len(R.compare(src,dst,helper['relocations'])['non_relocation_difference_offsets'])
        if diff == 0:
            qualified += calls[high]
        helper.update(low=hex(low), low_fields=l, high_fields=h, target_sha256=R.digest(dst),
                      fixed_differences=diff, sites=calls[high])
        print(hex(low),hex(high),calls[high],len(src),len(dst),'fixed differences',diff)
    print('same-build qualified', qualified, 'of 20 direct sites')
    proxy = row['helpers']['0x57ac0c0']
    require(proxy['fixed_differences'] == 0 and qualified == 11, 'proxy extent')
    require(proxy['high_fields'] == {'44':'0x931a20', '107':'0x64df4a0', '186':'0x64df4a0'}
            and R.refers(image,0x57ac0c0,44,('table',proxy['table'])), 'proxy destinations')
    require(prior_proxy_length() == 185, 'prior proxy control')
    require(target[20:26].hex() == '4883f8100f87' and image.operand(A,26) == A+789 and
            image.operand(A,1055) == image.operand(A,855) == A+1272, 'bounds and shared tail')
    for n, _, table in old_doc['control']:
        require(n != len(body) and not R.refers(image,A,33,('table',table)), 'layout control')
    row.update(comparison=stats, destinations=offsets, target_body_sha256=R.digest(target))
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--build', nargs=2, type=Path)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--record', action='store_true')
    mode.add_argument('--register', action='store_true')
    args = ap.parse_args()
    require(R.digest(image.data) == R.SHA == old_doc['target_sha256'], 'digest')
    print('Linux x86-64 node #115', R.SHA)
    proof = HERE/'comparison.json'
    body = (LOW/'bodies.bin').read_bytes()
    prior, = R.unpack(old_doc)
    require(R.digest(body) == prior['source_body_sha256'] and prior['start'] == CANON, 'low')
    if args.build:
        first, second = args.build
        require(first.resolve() != second.resolve(), 'two builds')
        build = collect(first, prior, body)
        require(build == collect(second, prior, body), 'build outputs')
    else:
        require(not args.record, 'builds required')
        build = json.loads(proof.read_bytes())['build']
    fr = frames.get(A)
    require(fr['fde'] == build['fde'] and fr['size'] == B-A and
            U.compare(fr,frames.read,*(bytes.fromhex(build[k]) for k in ('cie','cfi','lsda'))) == 0, 'frame')
    print('FDE',hex(fr['fde']),'LSDA',len(build['lsda'])//2)
    incoming = callers(prior['symbol'])
    for a, sites in incoming.items():
        print('from', a, *sites)
    row = compare(dict(prior, start=A, end=B, callers=incoming, refers=build['refers'],
                       helpers=json.loads(json.dumps(build['helpers'], sort_keys=True))), body)
    placed = bytearray(body)
    for pos, value in row['destinations'].items():
        i = int(pos)
        placed[i:i+4] = (int(value,16)-A-i-4).to_bytes(4,'little',signed=True)
    raw = image.body(A)
    require(placed == raw and placed != raw[:-1] and placed != raw+b'\0', 'placements')
    masked = {int(pos)+i for pos in row['destinations'] for i in range(4)}
    for pos in (0, 20, 1059, 1272, max(set(range(len(raw)))-masked)):
        require(pos not in masked, 'fixed probe')
        bad = bytearray(raw)
        bad[pos] ^= 1
        require(not R.compare(body,bad,row['relocations'])['relocation_qualified'], 'fixed corruption')
    for pos in row['destinations']:
        bad = bytearray(raw)
        bad[int(pos)] ^= 1
        require(R.compare(body,bad,row['relocations'])['relocation_qualified'] and placed != bad, 'field')
    print('Rejected two layout tables, reversed switch, extent changes, five fixed and 59 field mutations')
    for key in ('code','symbol','relocations'):
        for helper in row['helpers'].values():
            del helper[key]
    doc = dict(target_sha256=R.SHA,build=build,record=row)
    if args.record:
        proof.write_text(json.dumps(doc,indent=2, sort_keys=True)+'\n')
    require(json.loads(proof.read_bytes()) == doc, 'replay')
    print('comparison.json',R.digest(proof.read_bytes()))
    if args.record:
        return
    registry = load()
    low, = [w for w in registry['windows'] if w['target']=='node115' and w['start']==CANON]
    require(low['source']['path'] == str(LOW/'bodies.bin') and low['source']['offset']==0 and
            low['source']['body_sha256']==R.digest(body), 'shared body')
    path = str(proof.relative_to(Path.cwd()))
    win = dict(id='node115-aw-hip3-drop-57aae40', label='Hip3DeployAction drop via nine decoders',
               component='action-wire',target='node115',start=A,end=B,source=low['source'],
               source_kind='Rust 1.95.0 ThinLTO, reused compiled section from 0x3b62c50',
               target_body_sha256=R.digest(raw),evidence=path,
               boundary_basis='Whole FDE, STT_FUNC, CIE, CFI, LSDA and 36 caller edges',
               relocations=dict(path=path,pointer=['record','relocations']))
    hits = [w for w in registry['windows'] if w['target']=='node115' and w['start']<B and w['end']>A]
    require(hits==[win] or (args.register and not hits), 'occupied')
    if args.register:
        upsert_windows([win],shard='research/byte-windows/fp-action-wire.json',evidence={path:R.digest(proof.read_bytes())})
    else:
        require(registry['evidence_sha256'][path]==R.digest(proof.read_bytes()),'pin')


old_doc = json.loads((LOW/'comparison.json').read_bytes())
if __name__ == '__main__':
    main()
