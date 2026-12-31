"""Check #115's search, pending results, retry and fresh-snapshot path."""
import hashlib
import importlib.util
import json
import struct
import sys
from search import HERE, Search, load_image, SHA256
from plans import tables, WORDS
from frames import frames
from staking_listed_set115 import Panicked

BASE = HERE.parent / 'RE-012-node115-gossip-nv-channel'
spec = importlib.util.spec_from_file_location('broadcast', BASE / 'verify.py')
broadcast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broadcast)

SITES = {
    0x5a826eb:0x5a84ac8, 0x5a826f1:0x5a84b4c,
    0x5a84adf:0x64aaee0, 0x5a84ae9:0x57d2f80, 0x5a84afa:0x5a84b4c,
    0x5a84b62:0x5a84c60, 0x5a84dac:0x5a84dcd,
    0x5a84f40:0x5ba1c90, 0x5a84f70:0x5a85306, 0x5a85301:0x57bb960,
    0x5a85309:0x5646050, 0x5a85316:0x5a854b2, 0x5a85458:0x5a852e0,
    0x56460ee:0x5a8a350, 0x564613a:0x56460d0, 0x5a8a3ea:0x5a8a4d4, 0x5a8a3f4:0x5a8a3d0,
    0x5a855a0:0x449043, 0x5a85664:0, 0x5a856d1:0x5a64aa0, 0x5a856de:4,
    0x5a856e2:0x5a86a90, 0x5a85790:3, 0x5a85794:0x5a85b52,
    0x5a858d5:0x445dce, 0x5a859aa:2, 0x5a859be:1, 0x5a859c5:0x5a869dd,
    0x5a859fd:1, 0x5a85a2c:0x5a6a640, 0x5a85a3a:69, 0x5a85a3e:0x5a86a7c,
    0x5a85b05:68, 0x5a85b32:4, 0x5a85b36:0x5a85d45, 0x5a85c06:2,
    0x5a85c22:0x5a85d90, 0x5a85cce:0x64b86d8, 0x5a85d2a:0x5a85994, 0x5a85e51:0x443279,
    0x5a86523:0x44c942, 0x5a86620:0x5a869dd, 0x5a866e9:0x5acbae0,
    0x5acbbaf:0, 0x5acbbb6:0x5acbbe4, 0x5acbd05:0, 0x5acbd0c:0x5acbd3f, 0x5a8671f:0x57bb960,
    0x5a86a00:0x4593d0, 0x5a86a25:0x5a2f760, 0x5a86a2c:0x5a86a88, 0x5a86a77:0x5a85306,
    0x5a86a84:4, 0x5a86a8c:5, 0x5a86a90:3, 0x5a86aa3:3, 0x5a86aa6:0x5a888ba,
    0x5a87ec3:2, 0x5a87eff:0x5969290, 0x5a87f24:0x5a404e0,
}


def evidence(run):
    broadcast.REF.update(SITES)
    broadcast.SLOTS.update({0x64e0b18:0x150b310})
    result, ops = broadcast.evidence(run)
    im = run.image
    for va, suffix, line, col in [(0x64aaee0,'node/src/gossip_config.rs',103,32),
                                  (0x64b86d8,'node/src/gossip_config.rs',228,21),
                                  (0x64b81a8,'base/src/lu.rs',75,5)]:
        loc = im.location(va,im.relative())
        assert loc[0].endswith(suffix) and loc[1:] == (line,col)
        result['locations'][hex(va)] = loc
    for va, value in [
        (0x4593d0,struct.pack('<d',5.0)), (0x449044,b'connecting to peer: '),
        (0x44327a,b'successfully received greeting from peer, send_abci='),
        (0x445dcf,b'error connecting to candidate peer '),
        (0x44c943,b'failed to get new peers, re-using current peers: ')]:
        assert broadcast.read(im,va,len(value)) == value, hex(va)
    return result, ops


def controls(run,ops):
    rows = {}
    plain = dict(configs=[([1,2,3],0,1)],script=['fs'],wait=1)
    filters = dict(configs=[([1],1,0)],script=['fs'],mapping=[(6,1),(7,1)],wait=1)
    choice = dict(configs=[([1,2],0,1)],script=['s'],random=WORDS[2])
    # Offset and replacement byte, or reverse a conditional jump.
    for pc, case, patch in [
        (0x5a84ef8,plain,(2,0xbb)), (0x5a84f18,filters,(-1,0x41)),
        (0x5a859be,filters,(-1,0)), (0x5a859c5,filters,None),
        (0x564613a,dict(plain,script=['s']),None), (0x5a8a3ea,choice,None),
        (0x5acbbaf,filters,(-1,1)), (0x5acbbb6,filters,None),
        (0x5acbd05,filters,(-1,1)), (0x5acbd0c,filters,None),
        (0x5a86a2c,plain,None), (0x5a86a00,plain,'ten'),
    ]:
        op = ops[pc]
        raw = bytearray(op.bytes)
        if patch is None:
            assert op.mnemonic.startswith('j') and op.mnemonic != 'jmp'
            raw[int(raw[0]==15)] ^= 1
        elif patch == 'ten':
            assert broadcast.read(run.image,0x4593e8,8) == struct.pack('<d',10.0)
            raw[-4:] = struct.pack('<i',0x4593e8 - pc - len(raw))
        else:
            off, byte = patch
            raw[off] = byte
        diff = {pc+i:b for i,b in enumerate(raw) if b!=op.bytes[i]}
        assert len(diff) == 1
        baseline = run.search(**case)
        run.set_code_patch(diff)
        try:
            changed = run.search(**case)
        finally:
            run.set_code_patch({})
        assert changed != baseline,hex(pc)
        rows[hex(pc)] = dict(bytes=raw.hex(), baseline=baseline, changed=changed)
    # With a second shuffle of two remaining roots the same reversal
    # reaches the VecDeque bounds panic instead of selecting a new peer.
    baseline = run.search(**plain)
    run.set_code_patch({0x564613a:0x76})
    try:
        run.search(**plain)
        raise AssertionError('expected bounds panic')
    except Panicked:
        assert run.pc == 0x5646185
        rows['0x564613a-retry'] = dict(bytes=rows['0x564613a']['bytes'],
            baseline=baseline, changed=','.join(run.events), panic=hex(run.pc))
    finally:
        run.set_code_patch({})
    return rows


if __name__ == '__main__':
    write = sys.argv[1:] == ['--write']
    run = Search(load_image())
    counts = tables(run,write)
    result,ops = evidence(run)
    assert (HERE/'frames.tsv').read_text() == frames()
    result.update(counts=counts, controls=controls(run,ops), checksums={
        name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
        for name in ('decisions.tsv','frames.tsv')})
    data = (json.dumps(result,indent=2, sort_keys=True) + '\n').encode()
    path = HERE/'records.json'
    if write:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print(SHA256,counts,result['steps'],'steps',result['visited'],'visited',
          len(result['controls']),'changed outcomes')
