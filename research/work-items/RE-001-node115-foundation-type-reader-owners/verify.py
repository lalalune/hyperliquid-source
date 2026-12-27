"""Check that each foundation placeholder reader of RE-001-node115-function-owners names one type, and give it that type's owner.

Reads the #115 ELF as data (never runs it). Without --apply it only writes review.tsv and summary.json.
With --apply it also sets component and label of the verified windows in research/byte-windows/*.json.
"""
import csv, hashlib, importlib.util, json, re, runpy, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS = ROOT / 'research/work-items/RE-001-node115-function-owners'
ELF = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# RE-012-node115-transport-owner-corrections later moved the GossipPriorityGasAuctionChange readers to action-wire on
# caller evidence the type table does not have. restore() gives the registry view this review was made for.
_spec = importlib.util.spec_from_file_location(
    'corrections', ROOT / 'research/work-items/RE-012-node115-transport-owner-corrections/corrections.py')
corrections = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(corrections)
KIND = r'(?:tuple struct|unit struct|newtype struct|struct variant|tuple variant|newtype variant|unit variant|struct|enum)'
COUNTED = re.compile(KIND + r' ([A-Z]\w*)(?:::\w+)? with \d+ elements?')
WRONG_TYPE_OWNER = {
    'Mempool': 'move-review.tsv: decoders called from BuildBlockContext (HyperEvm), not node/src/consensus/mempool.rs',
    'ErrDurGuard': 'move-review.tsv: decoders called from l1 Exchange and Oracle, so not the node crate',
}
LABEL = re.compile(r'^(.*?)( family)? \((0x[0-9a-f]+)\)$')


# Only these two placeholders already belonged to evm at review time
# and later moved to assets in RE-001-node115-function-owners.
EVM_READERS = {
    'node115-fp-elf-json-struct-reader-1f32ee0': (0x1f32ee0, 0x1f33907),
    'node115-fp-elf-json-struct-reader-403b210': (0x403b210, 0x403bcf0),
}


def historical_readers(windows, read):
    restore = runpy.run_path(str(OWNERS / 'moved.py'))['restore']
    selected = []
    for w in windows:
        if w['id'] not in EVM_READERS or w['component'] != 'assets' or w.get('dependency'):
            continue
        start, end = EVM_READERS[w['id']]
        if (w['start'], w['end']) != (start, end) or (
                hashlib.sha256(read(start, end - start)).hexdigest() != w['target_body_sha256']):
            raise ValueError('changed EvmContract reader ' + w['id'])
        selected.append(w)
    return {w['id']: w for w in restore(selected) if w['component'] == 'evm' and not w.get('dependency')}


def sections(blob):
    elf = ELFFile(__import__('io').BytesIO(blob))
    return {s.name: (s['sh_addr'], s['sh_offset'], s['sh_size']) for s in elf.iter_sections() if s['sh_addr']}


def relative(blob, sec):
    """R_X86_64_RELATIVE addends by place: the pointer values the loader writes into .data.rel.ro."""
    _, off, size = sec['.rela.dyn']
    return {r: a for r, info, a in struct.iter_unpack('<QQq', blob[off:off + size]) if info & 0xffffffff == 8}


EXPECTED_OFFLINE_LOG_EXACT = ['$ git rev-parse HEAD', 'edcfbaf41d4dffa002f9b37da3f8bce59beb2fbe', '$ python3 verify.py   (registry as on main; placeholders.tsv copied by verify.py --seed from ../RE-001-node115-function-owners/proposed-moves.tsv)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "verified_rows_at_their_owner": 15, "placeholders_listed": 490, "verdicts": {"kept: type table rejected in review": 8, "owner verified": 482}, "verified_windows": 482, "verified_bytes": 1697233, "verified_per_owner": {"action-wire": {"windows": 197, "bytes": 649027}, "assets": {"windows": 13, "bytes": 56892}, "bridge": {"windows": 20, "bytes": 86902}, "consensus": {"windows": 7, "bytes": 7436}, "dex-registry": {"windows": 8, "bytes": 33285}, "evm": {"windows": 7, "bytes": 33540}, "evm-rpc": {"windows": 6, "bytes": 11800}, "exchange": {"windows": 44, "bytes": 205590}, "fees": {"windows": 24, "bytes": 97691}, "l1-shared": {"windows": 20, "bytes": 89448}, "node-runtime": {"windows": 32, "bytes": 98655}, "orderbook": {"windows": 26, "bytes": 58495}, "risk": {"windows": 36, "bytes": 136233}, "staking": {"windows": 21, "bytes": 47523}, "transport": {"windows": 5, "bytes": 20204}, "vaults": {"windows": 16, "bytes": 64512}}}', '$ sha256sum ../RE-001-node115-function-owners/proposed-moves.tsv placeholders.tsv', '5daa75275ea160cf3b62db9f22bb224fbd8bb1cf887e218eb76e69a7b0f31be6  ../RE-001-node115-function-owners/proposed-moves.tsv', '77ce4ba60079d642c7e39b30715bba76ee66ed6c2781776028c906168e0bc2b0  placeholders.tsv', '$ python3 verify.py --apply', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "verified_rows_at_their_owner": 15, "placeholders_listed": 490, "verdicts": {"kept: type table rejected in review": 8, "owner verified": 482}, "verified_windows": 482, "verified_bytes": 1697233, "verified_per_owner": {"action-wire": {"windows": 197, "bytes": 649027}, "assets": {"windows": 13, "bytes": 56892}, "bridge": {"windows": 20, "bytes": 86902}, "consensus": {"windows": 7, "bytes": 7436}, "dex-registry": {"windows": 8, "bytes": 33285}, "evm": {"windows": 7, "bytes": 33540}, "evm-rpc": {"windows": 6, "bytes": 11800}, "exchange": {"windows": 44, "bytes": 205590}, "fees": {"windows": 24, "bytes": 97691}, "l1-shared": {"windows": 20, "bytes": 89448}, "node-runtime": {"windows": 32, "bytes": 98655}, "orderbook": {"windows": 26, "bytes": 58495}, "risk": {"windows": 36, "bytes": 136233}, "staking": {"windows": 21, "bytes": 47523}, "transport": {"windows": 5, "bytes": 20204}, "vaults": {"windows": 16, "bytes": 64512}}}', 'rewrote 1 shards; moved 467', '$ python3 verify.py   (after the move)', '{"target_sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "verified_rows_at_their_owner": 482, "placeholders_listed": 490, "verdicts": {"kept: type table rejected in review": 8, "owner verified": 482}, "verified_windows": 482, "verified_bytes": 1697233, "verified_per_owner": {"action-wire": {"windows": 197, "bytes": 649027}, "assets": {"windows": 13, "bytes": 56892}, "bridge": {"windows": 20, "bytes": 86902}, "consensus": {"windows": 7, "bytes": 7436}, "dex-registry": {"windows": 8, "bytes": 33285}, "evm": {"windows": 7, "bytes": 33540}, "evm-rpc": {"windows": 6, "bytes": 11800}, "exchange": {"windows": 44, "bytes": 205590}, "fees": {"windows": 24, "bytes": 97691}, "l1-shared": {"windows": 20, "bytes": 89448}, "node-runtime": {"windows": 32, "bytes": 98655}, "orderbook": {"windows": 26, "bytes": 58495}, "risk": {"windows": 36, "bytes": 136233}, "staking": {"windows": 21, "bytes": 47523}, "transport": {"windows": 5, "bytes": 20204}, "vaults": {"windows": 16, "bytes": 64512}}}', '$ cut -f3,6 review.tsv | sort | uniq -c', '    197 action-wire\towner verified', '     13 assets\towner verified', '     20 bridge\towner verified', '      7 consensus\towner verified', '      8 dex-registry\towner verified', '      7 evm\towner verified', '      6 evm-rpc\towner verified', '     44 exchange\towner verified', '     24 fees\towner verified', '      8 foundation\tkept: type table rejected in review', '     20 l1-shared\towner verified', '     32 node-runtime\towner verified', '     26 orderbook\towner verified', '      1 registered\tverdict', '     36 risk\towner verified', '     21 staking\towner verified', '      5 transport\towner verified', '     16 vaults\towner verified', '$ grep -v "owner verified" review.tsv', 'start_va\twindow_id\tregistered\ttypes\tproposed_owner\tverdict', '0x1809b50\telf-rmp-message-readers-1809b50\tfoundation\tMempool\tcomponent:consensus\tkept: type table rejected in review', '0x1812ea0\tnode115-fp-elf-rmp-struct-reader-1812ea0\tfoundation\tErrDurGuard\tcomponent:node-runtime\tkept: type table rejected in review', '0x1e848c0\tnode115-fp-elf-json-struct-reader-1e848c0\tfoundation\tMempool\tcomponent:consensus\tkept: type table rejected in review', '0x1ec9a20\tnode115-fp-elf-json-struct-reader-1ec9a20\tfoundation\tErrDurGuard\tcomponent:node-runtime\tkept: type table rejected in review', '0x2f97dc0\tnode115-fp-elf-rmp-struct-reader-2f97dc0\tfoundation\tErrDurGuard\tcomponent:node-runtime\tkept: type table rejected in review', '0x40898f0\tnode115-fp-elf-json-struct-reader-40898f0\tfoundation\tErrDurGuard\tcomponent:node-runtime\tkept: type table rejected in review', '0x47e1260\telf-rmp-message-readers-47e1260\tfoundation\tMempool\tcomponent:consensus\tkept: type table rejected in review', '0x47ea590\tnode115-fp-elf-rmp-struct-reader-47ea590\tfoundation\tErrDurGuard\tcomponent:node-runtime\tkept: type table rejected in review', '$ wc -l moved.tsv', '468 moved.tsv']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    apply = '--apply' in sys.argv
    out = Path(sys.argv[sys.argv.index('--out') + 1]) if '--out' in sys.argv else PACKET
    blob = ELF.read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA
    sec = sections(blob)
    rel = relative(blob, sec)

    def inside(name, va, n=1):
        a, _, s = sec[name]
        return a <= va and va + n <= a + s

    def read(va, n):
        for a, off, s in sec.values():
            if a <= va and va + n <= a + s:
                return blob[off + va - a: off + va - a + n]
        return None

    frozen = PACKET / 'placeholders.tsv'
    if '--seed' in sys.argv:
        with (OWNERS / 'proposed-moves.tsv').open() as fh:
            lines = fh.readlines()
        keep = [l for l in lines[1:] if l.split('\t')[3] == 'foundation' and l.split('\t')[6] == 'window has no real owner yet']
        frozen.write_text(lines[0] + ''.join(keep))
    moves = list(csv.DictReader(frozen.open(), delimiter='\t'))
    sys.path.insert(0, str(ROOT / 'research/work-items/RE-001-node115-four-list-owner-moves'))
    from owner_moves import before  # the owners of the day of this review
    l1_shared_before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
    shards = {p: json.loads((ROOT / p).read_text()) for p in reg['shards']}
    where = {}
    for p, d in shards.items():
        for i, w in enumerate(d.get('windows', [])):
            if w.get('target') == 'node115':
                where[w['id']] = (p, i)
    prior = historical_readers((shards[p]['windows'][i] for wid, (p, i) in where.items()
                                if wid in EVM_READERS), read)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows, verified = [], []
    for m in moves:
        start = int(m['start_va'], 16)
        loc = where.get(m['window_id'])
        row = {'start_va': m['start_va'], 'window_id': m['window_id'], 'proposed_owner': m['proposed_owner']}
        if not loc:
            rows.append({**row, 'verdict': 'not in registry', 'types': '', 'registered': ''}); continue
        w, = corrections.restore(before(l1_shared_before([shards[loc[0]]['windows'][loc[1]]])))
        w = prior.get(w['id'], w)
        row['registered'] = w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')
        target_owner = m['proposed_owner'].split(':', 1)[1]
        if w['component'] not in ('foundation', target_owner) or w.get('dependency') or w['start'] != start:
            rows.append({**row, 'verdict': 'already moved or tagged', 'types': ''}); continue
        named = set()
        for ins in md.disasm(read(w['start'], w['end'] - w['start']), w['start']):
            if ins.mnemonic != 'lea':
                continue
            op = ins.operands[1]
            if op.mem.base != capstone.x86.X86_REG_RIP:
                continue
            to = ins.address + ins.size + op.mem.disp
            if not inside('.data.rel.ro', to, 16):
                continue
            n = struct.unpack('<Q', read(to + 8, 8))[0]
            ptr = rel.get(to)
            if ptr is None:
                continue
            if not 0 < n < 200:
                continue
            raw = read(ptr, n)
            if not raw:
                continue
            t = raw.decode('utf-8', 'replace')
            mm = COUNTED.fullmatch(t)
            if mm:
                named.add(mm[1])
        row['types'] = ','.join(sorted(named))
        listed, basis = m['evidence'].rsplit(' (', 1)
        if named & set(WRONG_TYPE_OWNER):
            row['verdict'] = 'kept: type table rejected in review'
        elif len(named) != 1:
            row['verdict'] = 'kept: names %d types' % len(named)
        elif named != {listed} or basis not in ('reviewed)', 'file)'):
            row['verdict'] = 'kept: code names %s, table %s' % (','.join(sorted(named)), m['evidence'])
        else:
            row['verdict'] = 'owner verified'
            verified.append((loc, w, next(iter(named)), target_owner))
            row['applied'] = 'yes' if w['component'] == target_owner else 'no' 
        rows.append(row)
    cols = ['start_va', 'window_id', 'registered', 'types', 'proposed_owner', 'verdict']
    with (out / 'review.tsv').open('w', newline='') as fh:
        wr = csv.DictWriter(fh, cols, delimiter='\t', lineterminator='\n')
        wr.writeheader()
        for r in sorted(rows, key=lambda r: int(r['start_va'], 16)):
            wr.writerow({c: r.get(c, '') for c in cols})
    tally = {}
    for r in rows:
        tally[r['verdict']] = tally.get(r['verdict'], 0) + 1
    per = {}
    for _, w, _, owner in verified:
        e = per.setdefault(owner, [0, 0]); e[0] += 1; e[1] += w['end'] - w['start']
    summary = {'target_sha256': SHA, 'verified_rows_at_their_owner': sum(r.get('applied') == 'yes' for r in rows), 'placeholders_listed': len(moves), 'verdicts': dict(sorted(tally.items())),
               'verified_windows': len(verified), 'verified_bytes': sum(w['end'] - w['start'] for _, w, _, _ in verified),
               'verified_per_owner': {k: {'windows': v[0], 'bytes': v[1]} for k, v in sorted(per.items())}}
    (out / 'summary.json').write_text(json.dumps(summary, indent=1) + '\n')
    print(json.dumps(summary))
    if apply:
        touched, moved = set(), []
        for (p, i), w, t, owner in verified:
            if w['id'] in prior or w['component'] == owner:
                continue
            m = LABEL.match(w['label'])
            if not m:
                raise SystemExit('unexpected label ' + w['label'])
            moved.append('%s\t%s\t%s\t%s\n' % (w['id'], hex(w['start']), t, owner))
            w['component'] = owner
            w['label'] = '%s of %s%s (%s)' % (m[1], t, m[2] or '', m[3])
            touched.add(p)
        for p in sorted(touched):
            (ROOT / p).write_text(json.dumps(shards[p], separators=(',', ':')) + '\n')
        if moved:
            (PACKET / 'moved.tsv').write_text('window_id\tstart_va\ttype\tcomponent\n' + ''.join(moved))
        print('rewrote', len(touched), 'shards; moved', len(moved))


if __name__ == '__main__':
    main()
