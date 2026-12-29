"""Rebuild tracker entries and check unwind metadata at their actual linked PCs."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tempfile
from unittest.mock import patch

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3917-bridge-deposit-entries'))
import check
from check import digest, require, reject, v


def decoder(data, size, starts):
    """Decode only the two LSDA forms encountered in these functions."""
    pos = 0

    def byte():
        nonlocal pos
        require(pos < len(data), 'short LSDA')
        pos += 1
        return data[pos - 1]

    def uleb():
        value = 0
        for shift in range(0, 21, 7):
            n = byte()
            value |= (n & 127) << shift
            if n < 128:
                return value
        raise ValueError('oversized LSDA integer')

    require(byte() == 255, 'explicit landing base')
    kind = byte()
    require(kind in (255, 155), 'type encoding')
    types = uleb() + pos if kind == 155 else None
    require(byte() == 1, 'call-site encoding')
    stop = uleb() + pos
    sites = []
    last = 0
    while pos < stop:
        start, length, pad, action = (uleb() for _ in range(4))
        last_end = start + length
        require(last <= start < last_end <= size and start in starts and last_end in starts,
                'protected range')
        require(pad in starts and pad < size and action in (0, 1) and (not action or pad > 0),
                'landing offset')
        last = last_end
        sites.append([start, length, pad, action])
    require(pos == stop and sites and bool(types) == any(r[3] for r in sites), 'table end')
    if types:
        require(data[pos:pos+2] == b'\x7f\x00', 'filter -1, no next action')
        pos += 2
        require(types == (pos+3) & ~3 and not any(data[pos:types]), 'type base')
        pos = types
        require(byte() == 0, 'empty filter list')
    end = (pos+3) & ~3
    require(end <= len(data) and not any(data[pos:end]), 'four byte alignment')
    return data[:end], sites


class Image:
    def __init__(self, data, node):
        self.data = data
        self.node = node
        self.sections = v.sections(data)
        records = v.eh_frame_records(data, self.sections)[1]
        self.frames = {r['start']: r for r in records}
        ls = sorted({r['lsda'] for r in records if r['lsda']})
        self.next_table = dict(zip(ls, ls[1:]))
        self.dynamic = v.dynamic(data, self.sections)
        self.symbols = {} if node else v.symbols(data, self.sections)

    def read(self, addr, count):
        return v.read(self.data, self.sections, addr, count)

    def block(self, addr):
        return self.read(addr, 4+int.from_bytes(self.read(addr, 4), 'little'))

    def extract(self, pc, size, fields):
        item = self.frames[pc]
        f, c, l = (item[k] for k in ('fde', 'cie', 'lsda'))
        frame, common = self.block(f), self.block(c)
        require(item['end'] == pc + size, 'FDE range')
        out = dict(item, frame=frame.hex(), common=common.hex())
        if l:
            require(len(common) == 32 and common[8:14] == b'\x01zPLR\0'
                    and common[17:19] == b'\x07\x9b' and common[23:25] == b'\x1b\x1b'
                    and frame[16] == 4, 'zPLR')
            slot = c+19+struct.unpack_from('<i', common, 19)[0]
            personality = int(self.dynamic[slot], 16)
            if self.node:
                require((slot, personality) == (0x64efa28, 0x5cad7b0)
                        and personality in self.frames, 'target personality')
            else:
                require(self.symbols[personality][0] == 'rust_eh_personality', 'probe personality')
            span = self.next_table[l] - l
            dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            code = list(dis.disasm(self.read(pc, size), 0))
            require(code[-1].address + code[-1].size == size, 'incomplete decoding')
            starts = {i.address for i in code} | {size}
            table, sites = decoder(self.read(l, span), size, starts)
            reject(decoder, table[:-1], size, starts)
            edges = []
            destinations = {field['offset']: field['target_va' if self.node else 'probe_va']
                            for field in fields}
            for start, length, pad, action in sites:
                if not pad:
                    continue
                calls = [i for i in code if start <= i.address < start+length and i.mnemonic == 'call']
                require(calls and calls[-1].address + calls[-1].size == start+length,
                        'missing final protected call')
                for insn in calls:
                    end = insn.address + insn.size
                    opcode = bytes(insn.bytes[:-4])
                    require(opcode in (b'\xe8', b'\xff\x15'), 'unrecognized call')
                    dst = pc+end+int.from_bytes(insn.bytes[-4:], 'little', signed=True)
                    require(destinations.get(end-4) == dst, 'call not bound to the text relocation')
                    edges.append(dict(site=pc+insn.address, destination=dst, indirect=opcode != b'\xe8',
                                      landing=pc+pad, action=action))
            out['edges'] = edges
            out.update(slot=slot, personality=personality, span=span,
                       table=table.hex(), sites=sites)
        else:
            require(len(common) == 24 and common[8:12] == b'\x01zR\0'
                    and common[16] == 27 and frame[16] == 0, 'zR')
        return out


def checked(row, key, data):
    f, c, l = (row[k] for k in ('fde', 'cie', 'lsda'))
    block = bytearray(data)
    if key == 'frame':
        require(struct.unpack_from('<IiI', data, 4) ==
                (f+4-c, row['start']-f-8, row['end']-row['start']), 'frame links')
        block[4:12] = bytes(8)
        if l:
            require(f+17+struct.unpack_from('<i', data, 17)[0] == l, 'LSDA link')
            block[17:21] = bytes(4)
    if key == 'common' and l:
        require(c+19+struct.unpack_from('<i', data, 19)[0] == row['slot'], 'personality link')
        block[19:23] = bytes(4)
    return block


def compare(row, key, data, reference):
    require(checked(row, key, data) == reference, 'metadata mismatch')


def replay(directory, node):
    rows = {}
    examine = check.examine

    def capture(data, *args, **kwargs):
        bodies, doc = examine(data, *args, **kwargs)
        probe = Image(data, False)
        for k, row in doc['functions'].items():
            require(k not in rows, 'duplicate PC')
            size = row['end'] - row['start']
            left = node.extract(row['start'], size, row['relocations'])
            right = probe.extract(row['probe'], size, row['relocations'])
            require(bool(left['lsda']) == bool(right['lsda']), 'LSDA presence')
            for key in ['frame', 'common'] + (['table'] if left['lsda'] else []):
                a, b = (bytes.fromhex(r[key]) for r in (left, right))
                ref = checked(left, key, a)
                compare(right, key, b, ref)
                for i in range(len(b)):
                    reject(compare, right, key, b[:i]+bytes([b[i]^1])+b[i+1:], ref)
            rows[k] = dict(target=left, probe=right)
        return bodies, doc

    with patch.object(check, 'examine', capture):
        bodies, records = check.pair(directory, node.data, {a: r['end'] for a, r in node.frames.items()})
    require(bodies == (check.HERE/'bodies.bin').read_bytes() and
            records == json.loads((check.HERE/'records.json').read_text(encoding="utf-8")), 'text replay drift')
    require(len(rows) == 39 and rows.keys() == records['functions'].keys(), 'incomplete unwind set')
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (check.ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'wrong digest')
    node = Image(data, True)
    (check.ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=check.ROOT/'work') as scratch:
        rows = replay(Path(scratch)/'first', node)
        require(rows == replay(Path(scratch)/'second', node), 'metadata drift')
    lengths = {key: sum(len(bytes.fromhex(pair['target'].get(key, ''))) for pair in rows.values())
               for key in ('frame', 'common', 'table')}
    sites = [site for pair in rows.values() for site in pair['target'].get('sites', [])]
    print(v.SHA, 'two builds', len(rows), 'FDEs, bytes per reference', lengths)
    print(len(sites), 'ranges,', sum(bool(s[2]) for s in sites), 'with landing pads,',
          sum(s[3] for s in sites), 'with action 1')
    calls = [e for pair in rows.values() for e in pair['target'].get('edges', [])]
    print(len(calls), 'protected calls,', sum(e['indirect'] for e in calls), 'indirect')
    print('Rejected', sum(lengths.values()), 'single-byte metadata changes')
    path = HERE/'records.json'
    content = json.dumps(dict(sha256=v.SHA, functions=rows), indent=2)+'\n'
    if args.write:
        path.write_text(content, encoding="utf-8")
    require(content == path.read_text(encoding="utf-8"), 'record drift')


if __name__ == '__main__':
    main()
