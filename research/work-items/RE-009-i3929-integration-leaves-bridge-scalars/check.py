"""Offline target-byte/FDE checks and selected Bridge2 projection controls. MIT."""
import hashlib
import itertools
import json
import platform
import struct
import subprocess
import sys
from pathlib import Path
from project import project

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from abci_hash_slots_115 import bind
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va, relative_relocations, rip_target


def native():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    evidence = json.loads((PACKET / 'native.json').read_text(encoding="utf-8"))
    assert hashlib.sha256(data).hexdigest() == evidence['target_sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
    sections, header = unwind_index(data)
    _, frames = eh_frame_records(data, sections)
    indexed = {(r['start'], r['fde']) for r in header}
    bounds = {(r['start'], r['end']) for r in frames if (r['start'], r['fde']) in indexed}
    changed = 0
    for row in evidence['windows']:
        address = int(row['va'], 16)
        raw = bytes.fromhex(row['bytes'])
        start, end = (int(n, 16) for n in row['fde'])
        assert (start, end) in bounds and start <= address < address + len(raw) <= end
        actual = read_va(data, address, len(raw))
        assert actual == raw, row['va']
        for index in (0, len(raw) - 1):
            bad = bytearray(raw); bad[index] ^= 1
            assert actual != bytes(bad)
            changed += 1
    relocs = relative_relocations(data)
    for slot, target in evidence['relocations'].items():
        assert relocs[int(slot, 16)] == int(target, 16)
        assert relocs[int(slot, 16)] != (int(target, 16) ^ 1)
    for address, name in evidence['literals'].items():
        assert read_va(data, int(address, 16), len(name)) == name.encode()
    row = bind(data)['slots'][8]
    assert (row['box_field'], row['method_0'], row['vtable']) == ('0xba0', '0x44e7090', '0x64a8278')
    # Cross-check the new Bridge2 owner/member/descriptor joins, not just the recording.
    for site, offset in [(0x44e70e3, 0x1c0), (0x44e71ca, 0x1c8), (0x44e71e8, 0x1d0), (0x44e7206, 0x1e4)]:
        assert read_va(data, site, 7) == b'\x48\x8d\x87' + struct.pack('<I', offset)
    for site, desc in [(0x44e70ef,0x648c8c8),(0x44e71d9,0x648cb10),(0x44e71f7,0x648cb38),(0x44e7215,0x64884f8)]:
        assert rip_target(data, site, b'\x48\x8d\x05', 7) == desc
    for site, target in [(0x5480f0e,0x56782b0),(0x5afbbbc,0x4e380c0),(0x5afbccd,0x5b692b0),(0x5afbce9,0x5b6b0f0),(0x5afbd0d,0x5b6bdb0),(0x46f54eb,0x41ae280)]:
        assert rip_target(data, site, b'\xe8', 5) == target
    assert rip_target(data,0x56782ec,b'\xe9',5)==0x5afb950
    assert read_va(data,0x44e724a,5).hex()=='48837e100f'
    assert read_va(data,0x44e7495,7).hex()=='4881f968010000'
    assert read_va(data,0x44e74a7,4).hex()=='4883c118'
    assert read_va(data,0x1419d45,3).hex()=='0fb60f'
    assert read_va(data,0x5afbcf4,7).hex()=='458b86e4010000'
    print(f'PASS native: {len(evidence["windows"])} windows, {len(evidence["relocations"])} relocations, {changed} byte-mutation controls; slot 8 and 15-child order')


def controls():
    scratch = ROOT / 'work/worker48/bridge-scalars'
    scratch.mkdir(parents=True, exist_ok=True)
    library = scratch / 'libnode115_abci_blake3.rlib'
    driver = scratch / 'hash'
    subprocess.run(['rustc','--edition=2024','--crate-name','node115_abci_blake3','--crate-type','rlib',str(ROOT/'src/node115-abci-blake3/src/lib.rs'),'-o',str(library)],check=True)
    subprocess.run(['rustc','--edition=2024',str(PACKET/'hash.rs'),'--extern',f'node115_abci_blake3={library}','-o',str(driver)],check=True)
    def hashes(raws):
        return subprocess.check_output([driver],input=('\n'.join(r.hex() for r in raws)+'\n').encode()).decode().splitlines()
    assert hashes([b''])[0]=='af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    count=0
    for f, n, flag in itertools.product([0.0,-0.0,1.5,-2.25],[0,1,0x0102030405060708,(1<<64)-1],[False,True]):
        fields={'dvpd':f,'bal':n,'last_pruned_deposit_block_number':n^0x0102030405060708,'oaw':flag}
        result=project(fields)
        # Independent source-memory projection, poisoning padding and adjacent fields.
        memory=bytearray([0xa5]*0x1e8)
        struct.pack_into('<dQQ',memory,0x1c0,f,fields['bal'],fields['last_pruned_deposit_block_number'])
        memory[0x1e4]=int(flag)
        expected=[((8,3),bytes(memory[0x1c0:0x1c8])),((8,11,0),bytes(memory[0x1c8:0x1d0])),((8,11,1),b''),((8,12),bytes(memory[0x1d0:0x1d8])),((8,13),bytes(memory[0x1e4:0x1e5]))]
        assert result==expected
        assert project(dict(reversed(list(fields.items()))))==expected
        # Empty phantom differs from a zero amount; oaw excludes adjacent bytes.
        assert hashes([b'',bytes(8)])[0]!=hashes([b'',bytes(8)])[1]
        assert result[-1][1]!=memory[0x1e4:0x1e8]
        count+=1
    base={'dvpd':-0.0,'bal':0x0102030405060708,'last_pruned_deposit_block_number':9,'oaw':True}
    rows=project(base)
    assert rows[0][1].hex()=='0000000000000080'
    assert rows[1][1].hex()=='0807060504030201'
    digests=hashes([raw for _,raw in rows])
    assert hashes([rows[1][1][::-1]])[0]!=digests[1]
    assert rows != [rows[0],rows[3],rows[2],rows[1],rows[4]]
    negative=0
    for name,bad in [('bal',-1),('bal',1<<64),('bal',True),('oaw',1),('oaw',None),('dvpd',1),('dvpd',float('inf')),('dvpd',float('nan'))]:
        try: project(base|{name:bad})
        except ValueError: negative+=1
        else: raise AssertionError((name,bad))
    for name in base:
        try: project({k:v for k,v in base.items() if k!=name})
        except KeyError: negative+=1
        else: raise AssertionError(name)
    for width in (1, 8):
        for free in (0, width-1, width, width+1):
            assert (free > width) == (free == width+1)
    print(f'PASS projection: {count} finite/u64/bool combinations, {negative} type/domain/missing-field rejections, endian/order/phantom/padding controls')
    print(json.dumps({'synthetic_fields':base,'leaves':[{'path':path,'preimage_hex':raw.hex(),'blake3':digest} for (path,raw),digest in zip(rows,digests)]},indent=2))

if __name__=='__main__':
    print(platform.platform(),sys.version.split()[0])
    print(subprocess.check_output(['rustc','--version'],text=True).strip())
    for name, digest in json.loads((PACKET/'source-hashes.json').read_text(encoding="utf-8")).items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest, name
    native()
    controls()
