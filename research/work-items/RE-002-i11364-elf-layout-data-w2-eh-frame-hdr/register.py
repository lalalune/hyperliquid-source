#!/usr/bin/env python3
"""RE-002 #11364 elf-layout-data w2: .eh_frame_hdr search-table entries of rebuilt FDEs.

MIT. The .eh_frame_hdr binary-search table holds one 8-byte entry per FDE:
    initial_location - H   (sdata4, datarel)   the function's start
    fde_address      - H   (sdata4, datarel)   where the FDE sits in .eh_frame
with H the start of .eh_frame_hdr (table encoding 0x3b). An entry is computed here only for an
FDE that is itself registered rebuilt data:

  1. the FDE row comes from the rebuilt unwind records of RE-002-node115-unwind-data-windows or
     RE-011-i3922-evm-rpc-unwind-data-windows (records.tsv, section .eh_frame);
  2. the whole FDE lies inside one registered node115 .eh_frame data window whose source bytes
     equal the node (raw-equal);
  3. initial_location is decoded from that window's source bytes (pc_begin, pcrel sdata4 at
     FDE+8), not from the node, and must equal the start of a registered .text window;
  4. fde_address is the FDE's place, which the registered window fixes.

The node is read only to compare and to find the table slot that names this FDE (placement, as
for every other placed window). The 8 computed bytes must equal the node's bytes in that slot.
Adjacent slots with one owner (component and dependency of the function's .text window) form one
window. The 12-byte header and entries of FDEs that are not registered rebuilt data are left out.

  register.py              import: entries.tsv, hdr.bin, summary.json, the shard and its pins
  register.py --check      verify every committed entry again; fail on any difference
  register.py --self-test  corruption controls
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/elf-layout-data-w2.json'
SECTION = '.eh_frame_hdr'
INPUTS = ('research/work-items/RE-002-node115-unwind-data-windows',
          'research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows')
HEADER = 'slot\tpc\tfde\tfde_bytes\tfrom'
TABLE_AT = 12


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return (ROOT / path).read_bytes()


class Node:
    """Section geometry of the node and its .eh_frame_hdr table, for comparison and placement."""

    def __init__(self):
        target = unwind.load_target()
        self.secs = target.secs
        self.data = target.data
        h = self.secs[SECTION]
        self.hdr = h['address']
        version, ptr_enc, count_enc, table_enc = self.bytes(SECTION, self.hdr, 4)
        unwind.require((version, count_enc, table_enc) == (1, 0x03, 0x3b), 'unexpected .eh_frame_hdr encodings')
        (self.count,) = struct.unpack('<I', self.bytes(SECTION, self.hdr + 8, 4))
        unwind.require(TABLE_AT + 8 * self.count == h['size'], '.eh_frame_hdr size does not match its count')
        table = self.bytes(SECTION, self.hdr + TABLE_AT, 8 * self.count)
        self.slot_of = {}
        for i in range(self.count):
            _, fde = struct.unpack_from('<ii', table, 8 * i)
            self.slot_of[self.hdr + fde] = i

    def bytes(self, section, va, size):
        s = self.secs[section]
        unwind.require(s['address'] <= va and va + size <= s['address'] + s['size'], f'{va:#x} outside {section}')
        at = s['offset'] + va - s['address']
        return self.data[at:at + size]


def data_windows(section):
    """Every node115 data window of a section outside this shard: (start, end, source bytes or None)."""
    index = json.loads(read('research/data-windows.json'))
    rows = list(index.get('data_windows', []))
    for shard in index.get('shards', []):
        if shard != SHARD:
            rows += json.loads(read(shard)).get('data_windows', [])
    out = []
    for w in rows:
        if w.get('target') != 'node115' or w.get('section') != section:
            continue
        src, body = w.get('source'), None
        if src and src.get('encoding') == 'binary':
            blob = read(src['path'])[src['offset']:src['offset'] + src['length']]
            body = blob if len(blob) == w['size'] else None
        out.append((w['address'], w['address'] + w['size'], body))
    return sorted(out)


def text_windows():
    """Registered node115 .text windows: start -> (component, dependency)."""
    index = json.loads(read('research/byte-windows.json'))
    rows = list(index.get('windows', []))
    for shard in index.get('shards', []):
        rows += json.loads(read(shard))['windows']
    return {w['start']: (w['component'], w.get('dependency')) for w in rows if w['target'] == 'node115'}


class Frames:
    """Raw-equal registered .eh_frame windows, to locate an FDE in rebuilt bytes."""

    def __init__(self, node, windows=None, compare=True):
        self.spans = []
        for start, end, body in windows if windows is not None else data_windows('.eh_frame'):
            if body is not None and (not compare or body == node.bytes('.eh_frame', start, end - start)):
                self.spans.append((start, end, body))
        self.starts = [s for s, _, _ in self.spans]

    def record(self, va, size):
        import bisect
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0:
            return None
        start, end, body = self.spans[i]
        if va + size > end:
            return None
        return body[va - start:va - start + size]


def read_inputs():
    """(packet, fde_va, fde_size) for every .eh_frame row of the input packets."""
    out = []
    for packet in INPUTS:
        for line in read(f'{packet}/records.tsv').decode().splitlines()[1:]:
            section, va, size = line.split('\t')[:3]
            if section == '.eh_frame':
                out.append((packet, int(va, 16), int(size)))
    return out


def read_committed():
    out = []
    for line in (HERE / 'entries.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        _slot, _pc, fde, size, packet = line.split('\t')
        out.append((packet, int(fde, 16), int(size)))
    return out


def entry(node, frames, texts, row):
    """(slot, pc, 8 computed bytes, owner) for an FDE row, or the reason it is left out."""
    _packet, fde, size = row
    blob = frames.record(fde, size)
    if blob is None:
        return 'FDE not inside a registered raw-equal .eh_frame window'
    length, cie_pointer = struct.unpack_from('<Ii', blob, 0)
    if length + 4 != size or cie_pointer == 0:
        return 'window bytes are not this FDE'
    (pc_begin,) = struct.unpack_from('<i', blob, 8)
    pc = fde + 8 + pc_begin
    if pc not in texts:
        return 'initial location is not a registered .text window start'
    slot = node.slot_of.get(fde)
    if slot is None:
        return 'no table slot names this FDE'
    computed = struct.pack('<ii', pc - node.hdr, fde - node.hdr)
    if computed != node.bytes(SECTION, node.hdr + TABLE_AT + 8 * slot, 8):
        return 'entry differs from the node'
    return slot, pc, computed, texts[pc]


def build(node, frames, texts, rows, taken):
    kept, left_out, seen = [], Counter(), set()
    for row in rows:
        if row[1] in seen:
            left_out['FDE already taken from another input'] += 1
            continue
        got = entry(node, frames, texts, row)
        if isinstance(got, str):
            left_out[got] += 1
            continue
        va = node.hdr + TABLE_AT + 8 * got[0]
        if any(s < va + 8 and va < e for s, e, _ in taken):
            left_out['overlaps a data window of another shard'] += 1
            continue
        seen.add(row[1])
        kept.append((row, got))
    kept.sort(key=lambda k: k[1][0])
    merged, offset = [], 0
    for row, (slot, pc, blob, owner) in kept:
        va = node.hdr + TABLE_AT + 8 * slot
        last = merged[-1] if merged else None
        if last and last['owner'] == owner and last['end'] == va:
            last['end'] += 8
            last['blob'] += blob
            last['count'] += 1
        else:
            merged.append(dict(offset=offset, va=va, end=va + 8, blob=bytearray(blob), owner=owner, count=1,
                               first=pc))
        offset += 8
    windows = []
    for w in merged:
        component, dependency = w['owner']
        size = w['end'] - w['va']
        windows.append(dict(
            id=f'node115-elf-layout-w2-hdr-{w["va"]:x}', target='node115', component=component,
            **({'dependency': dependency} if dependency else {}), section=SECTION, address=w['va'],
            size=size, target_body_sha256=sha(node.bytes(SECTION, w['va'], size)),
            source_kind='Search-table entries computed from rebuilt FDE windows and .text window starts',
            label=f'{w["count"]} .eh_frame_hdr entries from function {w["first"]:#x}',
            boundary_basis='Adjacent table slots of rebuilt FDEs with one owner',
            evidence=f'{PACKET}/entries.tsv', relocations=None,
            source=dict(path=f'{PACKET}/hdr.bin', encoding='binary', offset=w['offset'], length=size,
                        body_sha256=sha(bytes(w['blob'])))))
    summary = dict(
        target_sha256=unwind.SHA256, section=SECTION, section_bytes=node.secs[SECTION]['size'],
        table_entries=node.count, input_fdes=len(rows), entries=len(kept), windows=len(windows),
        bytes=8 * len(kept), left_out=dict(sorted(left_out.items())),
        inputs=dict(Counter(r[0] for r, _ in kept)),
        owners=dict(Counter(f'{g[3][0]}/{g[3][1] or "-"}' for _, g in kept).most_common()))
    lines = [HEADER] + [f'{g[0]}\t{g[1]:x}\t{r[1]:x}\t{r[2]}\t{r[0]}' for r, g in kept]
    files = {'hdr.bin': b''.join(g[2] for _, g in kept),
             'entries.tsv': ('\n'.join(lines) + '\n').encode(),
             'summary.json': (json.dumps(summary, indent=1) + '\n').encode()}
    rows_json = ',\n'.join(json.dumps(w, separators=(',', ':')) for w in windows)
    shard = '{"schema_version":1,"windows":[],"data_windows":[\n' + rows_json + '\n]}\n'
    return files, shard


def index_doc():
    doc = json.loads(read('research/data-windows.json'))
    if SHARD not in doc['shards']:
        doc['shards'].append(SHARD)
    for name in ('entries.tsv', 'hdr.bin'):
        doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
    return json.dumps(doc, indent=2) + '\n'


def self_test(node, frames, texts, rows):
    """Each corruption must turn an accepted entry into a rejected one."""
    # A control FDE that is followed by another FDE inside the same window.
    row = next(r for r in rows if not isinstance(entry(node, frames, texts, r), str)
               and frames.record(r[1], r[2] + 4) is not None)
    slot, pc, _, _ = entry(node, frames, texts, row)
    fde = row[1]
    span = next(s for s in frames.spans if s[0] <= fde < s[1])
    flipped = bytearray(span[2]); flipped[fde - span[0] + 8] ^= 1
    no_span = [s for s in frames.spans if s is not span]
    # Without the raw-equal filter the corrupted pc_begin reaches the entry computation itself.
    flipped_frames = Frames(node, [(s[0], s[1], bytes(flipped) if s is span else s[2]) for s in frames.spans],
                            compare=False)
    other = struct.pack('<ii', pc - node.hdr, fde - node.hdr)
    cases = {
        'pc_begin byte flipped in the rebuilt FDE': (row, flipped_frames, texts),
        'pc_begin flipped, window raw-equal check kept': (row, Frames(node, [(s[0], s[1], bytes(flipped)
                                                                           if s is span else s[2])
                                                                          for s in frames.spans]), texts),
        'FDE window not registered': (row, Frames(node, no_span), texts),
        'FDE placed 4 bytes later': ((row[0], fde + 4, row[2]), frames, texts),
        'FDE size one byte longer': ((row[0], fde, row[2] + 1), frames, texts),
        'function .text window gone': (row, frames, {k: v for k, v in texts.items() if k != pc}),
    }
    for name, (r, f, t) in cases.items():
        result = entry(node, f, t, r)
        unwind.require(isinstance(result, str), f'self-test: {name} was accepted')
        print(f'rejected: {name}: {result}')
    # A wrong slot: the computed entry must differ from the neighbouring slot's node bytes.
    neighbour = node.bytes(SECTION, node.hdr + TABLE_AT + 8 * (slot + 1), 8)
    unwind.require(neighbour != other, 'self-test: entry equals its neighbouring slot')
    print('rejected: entry placed in the next slot: entry differs from the node')
    unwind.require(not isinstance(entry(node, frames, texts, row), str), 'self-test: control rejected')
    print('self-test passed: 7 corruptions rejected, uncorrupted control accepted')


def committed_owners(node, texts):
    """texts with each committed function's owner as the committed shard gives it, and how many differ.

    Owners are a copy of the .text window's owner taken at registration. Other packets move .text
    windows between owners, as RE-002-node115-unwind-data-windows notes: --check reports those and
    passes, and the next import takes the current owner.
    """
    owner = {}
    for w in json.loads((ROOT / SHARD).read_text(encoding="utf-8"))['data_windows']:
        for va in range(w['address'], w['address'] + w['size'], 8):
            owner[(va - node.hdr - TABLE_AT) // 8] = (w['component'], w.get('dependency'))
    out, stale = dict(texts), 0
    for line in (HERE / 'entries.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        slot, pc = line.split('\t')[:2]
        pc, mine = int(pc, 16), owner.get(int(slot))
        if pc in out and mine is not None and mine != out[pc]:
            out[pc], stale = mine, stale + 1
    return out, stale


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()
    node = Node()
    frames, texts = Frames(node), text_windows()
    if args.self_test:
        self_test(node, frames, texts, read_committed())
        return
    taken = data_windows(SECTION)
    if args.check:
        rows = read_committed()
        texts, stale = committed_owners(node, texts)
        files, shard = build(node, frames, texts, rows, taken)
        summary = json.loads(files['summary.json'])
        unwind.require(summary['entries'] == len(rows) and not summary['left_out'],
                       f'committed entries no longer all reproduce: {summary["left_out"]}')
        for name in ('hdr.bin', 'entries.tsv'):
            unwind.require((HERE / name).read_bytes() == files[name], f'{name} differs')
        unwind.require((ROOT / SHARD).read_text(encoding="utf-8") == shard, f'{SHARD} differs')
        unwind.require(json.loads(index_doc()) == json.loads(read('research/data-windows.json')),
                       'research/data-windows.json shard list or pins differ')
        print(f'{len(rows)} committed entries verified against the node; files, shard and pins reproduce')
        if stale:
            print(f'{stale} windows have an owner that the registry no longer gives their function (a copy taken at '
                  'registration); the next import takes the current owner')
        return
    files, shard = build(node, frames, texts, read_inputs(), taken)
    for name, blob in files.items():
        (HERE / name).write_bytes(blob)
    (ROOT / SHARD).write_text(shard, encoding="utf-8")
    (ROOT / 'research/data-windows.json').write_text(index_doc(), encoding="utf-8")
    print(files['summary.json'].decode(), end='')


if __name__ == '__main__':
    main()
