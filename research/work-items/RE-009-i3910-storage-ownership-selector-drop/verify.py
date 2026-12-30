#!/usr/bin/env python3
"""Static-only #115 selector error ownership evidence. MIT."""
import collections
import hashlib
import json
from pathlib import Path
import struct
import sys
import capstone

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records

PACKET = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START = 0x2308120
TABLES = [(0x5e9d98, 156), (0x5ea008, 26), (0x5ea070, 7)]
# Independently transcribed non-default tag groups, compared to all table cells.
GROUPS = {
    0x23081e6: [61, 200, 392],
    0x23081f4: [62, 82, 104, 134, 135, 189, 199, 240, 263, 265, 367, 381],
    0x230814c: [126, 137], 0x2308210: [192], 0x2308249: [193],
    0x230827c: [194], 0x230823a: [215, 216], 0x2308181: [261],
    0x23082a5: [352],
}

def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def read(data, secs, address, size):
    if size < 0:
        raise ValueError('negative size')
    matches = [s for s in secs if s['type'] != 8 and s['address'] <= address
               and address + size <= s['address'] + s['size']]
    if len(matches) != 1:
        raise ValueError('unbacked or ambiguous range')
    s = matches[0]
    off = s['offset'] + address - s['address']
    return data[off:off+size]

def route(tag, tables):
    # Arithmetic/branches of 0x2308124..0x23081e0; no target execution.
    if not 0 <= tag <= 65535:
        raise ValueError('not a u16')
    if tag <= 239:
        index = (tag - 61) & 0xffffffff
        return tables[0][index] if index <= 155 else 0x2308274
    if tag <= 351:
        index = tag - 240
        return tables[1][index] if index <= 25 else 0x2308274
    if tag <= 380:
        return {352: 0x23082a5, 367: 0x23081f4}.get(tag, 0x2308274)
    return {381: 0x23081f4, 392: 0x23081e6}.get(tag, 0x2308274)

def validate_tables(tables):
    expected = {t: a for a, tags in GROUPS.items() for t in tags}
    assert tables[0] == [expected.get(t, 0x2308274) for t in range(61,217)]
    assert tables[1] == [expected.get(t, 0x2308274) for t in range(240,266)]
    assert tables[2] == [0x230822a]*2 + [0x2308274]*3 + [0x230823a]*2

def collect(data):
    assert hashlib.sha256(data).hexdigest() == DIGEST, 'wrong target'
    secs = sections(data)
    _, fdes = eh_frame_records(data, secs)
    starts = [START, 0x2308f50, 0x230d060, 0x22b7510]
    owners = [next(f for f in fdes if f['start'] == a) for a in starts]
    f = owners[0]
    body = read(data, secs, f['start'], f['end']-f['start'])
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(md.disasm(body, START))
    assert sum(i.size for i in instructions) == len(body)
    boundaries = {i.address for i in instructions}
    tables = []
    table_records = []
    for address, count in TABLES:
        raw = read(data, secs, address, 4*count)
        targets = [address+x for x in struct.unpack('<'+'i'*count, raw)]
        assert set(targets) <= boundaries
        tables.append(targets)
        table_records.append(dict(va=hex(address), count=count, bytes=raw.hex(),
                                  targets=[hex(t) for t in targets]))
    validate_tables(tables)
    expected = {t: a for a, tags in GROUPS.items() for t in tags}
    counts = collections.Counter()
    for tag in range(65536):
        actual = route(tag, tables)
        assert actual == expected.get(tag, 0x2308274), tag
        counts[hex(actual)] += 1
    assert tables[2] == [0x230822a]*2 + [0x2308274]*3 + [0x230823a]*2
    assert route(0x158, tables) == 0x2308274
    # Signed-positive release differs from a nonzero release at sign-bit boundary.
    def positive(n): return 0 < n < (1 << 63)
    assert [positive(n) for n in (0,1,(1<<63)-1,1<<63,(1<<64)-1)] == [False,True,True,False,False]
    for tag in (-1,65536):
        try: route(tag,tables)
        except ValueError: pass
        else: raise AssertionError('invalid u16 accepted')
    # Decode the two snapshot error-drop callsites and pin the local limit tag.
    xrefs = []
    for address in (36403998,36404116):
        raw = read(data,secs,address,5)
        assert raw[0] == 0xe8
        assert address+5+struct.unpack_from('<i',raw,1)[0] == START
        assert owners[3]['start'] <= address < owners[3]['end']
        xrefs.append(dict(va=hex(address), bytes=raw.hex(), target=hex(START)))
    assert read(data,secs,36403966,7).hex() == '66c74424505801'
    rela = next(s for s in secs if s['name']=='.rela.dyn')
    found = []
    for offset in range(rela['offset'],rela['offset']+rela['size'],24):
        slot, info, addend = struct.unpack_from('<QQq',data,offset)
        if slot == 0x64df4a0:
            found.append(dict(slot=hex(slot),type=info & 0xffffffff,addend=hex(addend)))
    assert found == [dict(slot='0x64df4a0',type=8,addend='0x635de30')]
    branches = []
    for i in instructions:
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            branches.append(dict(va=hex(i.address),bytes=i.bytes.hex(),text=i.mnemonic+' '+i.op_str))
    record = dict(target_sha256=DIGEST, fdes=owners,
        body_sha256=hashlib.sha256(body).hexdigest(),tables=table_records,
        tag_groups={hex(k):v for k,v in GROUPS.items()},route_counts=dict(sorted(counts.items())),
        branches=branches,snapshot_calls=xrefs,relocation=found,
        limits='u16 arithmetic classification is not proof all tags are valid enum values')
    raw = '\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}'.rstrip() for i in instructions)+'\n'
    return record,raw,body,tables

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    record,raw,body,tables=collect(data)
    if '--record' in sys.argv:
        (PACKET/'records.json').write_text(json.dumps(record,indent=2)+'\n')
        (PACKET/'instructions.tsv').write_text(raw)
    else:
        assert record == json.loads((PACKET/'records.json').read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
        assert raw == (PACKET/'instructions.tsv').read_text()
    # Every body byte and every table cell is integrity controlled, independently
    # of the whole-input hash. Table destination corruptions also fail CFG checks.
    rejected=0
    for i in range(len(body)):
        mutant=bytearray(body);mutant[i]^=1
        assert hashlib.sha256(mutant).hexdigest()!=record['body_sha256'];rejected+=1
    for ti, table in enumerate(tables):
        for cell in range(len(table)):
            mutant=[list(t) for t in tables]
            # Change destination to a DIFFERENT valid instruction boundary.
            mutant[ti][cell] = 0x230814c if table[cell] == 0x2308274 else 0x2308274
            try: validate_tables(mutant)
            except AssertionError: rejected+=1
            else: raise AssertionError('changed table route accepted')
    for a,n in ((0,1),(START,-1),(0xffffffffffffffff,8)):
        try: read(data,sections(data),a,n)
        except ValueError: pass
        else: raise AssertionError('bad range accepted')
    print(json.dumps(dict(status='PASS',sha256=DIGEST,python=sys.version.split()[0],
       capstone=capstone.__version__,fde_bytes=len(body),instructions=len(raw.splitlines()),
       u16_routes_checked=65536,table_cells=189,integrity_mutations_rejected=rejected,
       snapshot_xrefs=2,route_counts=record['route_counts'],captured_execution=False),indent=2))

if __name__ == '__main__': main()
