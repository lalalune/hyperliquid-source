"""Reproduce the writer observations from #115 and check their dependencies."""
import hashlib
import importlib.util
import json
import struct
import sys

from observe import BASE, HERE, Mempool, SHA256, load_image, span, bundle
from bundles import tables
from noop import Action, actions
from elf_index import sections

spec = importlib.util.spec_from_file_location('receiver',BASE/'verify.py')
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)
receiver.SLOTS.update({
    0x64e87f0:0x36abb10,0x64e0ad8:0x1536a90,0x64dfeb0:0x14b7aa0,
    0x64e8d60:0x43bd4e0,0x64e4d08:0x2eabb50,0x64e0990:0x1629690,
    0x64e0f80:0x1546570,0x64e0f98:0x1546700,0x64e0fa0:0x1546000,
    0x64e0f88:0x64ffe50,0x64e74d8:0x5a81ed0,
})
receiver.REF.update({
    0x2af59c0:1,0x2af59d0:0x2af5a2d,0x2af59d2:0x606289,
    0x2af59e6:0x64e0f98,0x2af59fc:0x64e0fa0,0x2af5a02:1,0x2af5b03:0x64e74d8,
    0x2cc26dd:1,0x2cc26ed:0x2cc274a,0x2cc26ef:0x60f4b5,
    0x2cc2703:0x64e0f98,0x2cc2719:0x64e0fa0,0x2cc271f:1,0x2cc281f:0x64e74d8,
    0x5a887e6:0x64e87f0,0x5a887ec:0x1a2,0x5a887f6:0x5a888d3,
    0x5a88864:0x4e3eaa0,0x5a8886c:0x5b4f2c0,0x5a8887a:0x168,
    0x5a8894f:0x5a4a6f0,0x5a889db:0x581b0c0,
    0x36abb24:135,0x36abb2d:0x8a,0x36abc44:136,0x36abc50:1,
    0x36abc6b:0x64e0148,0x36abc9a:0x64e0150,0x36abcd5:0x64e0ad8,
    0x36abce3:0x36abd0d,0x36abced:126,0x36abd9d:0x36abdc1,
    0x36abe17:32,0x36abe33:0x32679a0,0x36abe38:9,0x36abe40:0x36abea8,
    0x3267b5d:0x38a9050,0x38a915c:0x64dfeb0,0x14b7af2:0x15165f0,
    0x36abe9d:0x36abe90,0x36abeec:0xc0,0x36abefa:50_000_000,
    0x36abf03:0x8c,0x36abf0a:0x36abf4c,0x36abff3:0x38d8420,
    0x36ac00e:0x168,0x36ac058:0x64e8d60,0x36ac0c6:0x1a2,
    0x38d8434:75,0x38d84f9:1,0x38d8508:94,0x38d855e:2,0x38d85c4:1,
    0x38d85cd:9,0x38d8572:0x8d,0x38d857e:0x8e,0x38d86de:0x8f,
    0x38d862f:1,0x38d8634:0x38d96c0,0x38d96fc:3,0x38d97d9:0xb2,
    0x38d9817:32,0x38d9829:0x36b6980,0x38d972a:0x36ac420,0x38d98a1:0x3c262a0,
    0x36b69d8:0x32a6050,0x30fbb32:0x64df9f8,0x36b6a7b:0x79a23c,
    0x36b6a9f:0x3a99ec0,0x36b6aa4:0x86,0x4d89716:0x914b04,0x4d8978d:0x51168b0,
    0x4d8974f:0x45a144,0x4d89764:0x45a204,
    0x4e3eac4:0x64e0990,0x4e3eb1e:0x64e0f80,0x4e3ec13:0x50e6760,
    0x4e3ec36:0x64e0f88,0x4e3ec4c:0x14c3950,0x4e3ec54:0x1533e80,
    0x50e67c2:0x4fcd860,0x50e67fc:0x5a80250,0x50e68c6:10,
    0x50e68dc:0x14c37f0,0x5a8028b:0x93b509,0x5a8029c:0x5073b20,
    0x5a802ad:0x93b86f,0x5a802c1:0x5091960,0x5073bf9:0x4e1c250,
    0x5091a3b:0x5923350,0x5091a49:0x168,0x5091a86:0x5923350,
    0x592338e:0x937aa4,0x592339f:0x5077ea0,0x5077f5a:0x53d6fd0,
    0x59233ba:1,0x59233ca:0x938094,0x59233db:0x5072c50,
    0x59233f4:0x937b61,0x5923405:0x50979c0,0x5097a7a:0x4d89700,
    0x5923416:1,0x5923426:0x9380a0,0x5923437:0x5079cc0,
    0x5923453:0x937a83,0x5923464:0x5079ee0,0x5923480:0x59d7540,
    0x59d7548:0x9380aa,0x59d7554:0x50796a0,
    0x53d7007:0x92469b,0x53d7034:0x92466c,0x53d705a:0x9247d2,
    0x53d701b:0x508a4f0,0x53d7045:0x508a4f0,0x53d706e:0x50768e0,
    0x508a5fa:0x4e1c600,0x4e1c64d:0x918566,0x4e1c68a:1,
    0x4e1c690:0x64e4d08,0x4e1c260:0x64e4d08,0x2eabb62:0x7830,0x2eabbaa:0x455d40,
})


def check_image(run,native):
    im = run.image
    read = lambda pc,n: receiver.read(im,pc,n)
    for pc,raw in [(0x606289,b'mempool_txs'),(0x60f4b5,b'mempool_txs'),
                   (0x93b509,b'tx_hash'),(0x93b86f,b'signed_actions'),
                   (0x937aa4,b'signature'),(0x938094,b'vaultAddressisFrontendexpiresAfter'),
                   (0x937b61,b'action'),(0x937a83,b'nonce'),(0x92469b,b'r'),
                   (0x92466c,b's'),(0x9247d2,b'v'),(0x455d40,b'0123456789abcdef'),
                   (0x918566,b'0x0'),(0x45a144,b'type'),(0x45a204,b'noop')]:
        assert read(pc,len(raw))==raw,hex(pc)
    for table,entry in [(0x79a23c,0x36b6a8b),(0x914b04,0x4d89726)]:
        assert table+struct.unpack('<i',read(table,4))[0]==entry
    sec = {s['name']:s for s in sections(im.blob)}
    off = sec['.rela.dyn']['offset']
    info, = [v for addr,v,a in struct.iter_unpack('<QQq',im.blob[off:off+sec['.rela.dyn']['size']])
             if addr==0x64df9f8 and a==0]
    assert info & 0xffffffff == 6
    index, = struct.unpack_from('<I',im.blob,sec['.dynsym']['offset']+24*(info>>32))
    off = sec['.dynstr']['offset']+index
    assert im.blob[off:off+5]==b'bcmp\0'
    run.machine.cache.update(native.machine.cache)
    run.machine.seen.update(native.machine.seen)
    run.machine.steps += native.machine.steps
    out,ops = receiver.evidence(run)
    out['external'] = {'0x64df9f8':'bcmp'}
    return out,ops


def controls(run,ops):
    base = bundle(span())
    rich = bundle(span(1,1,1,1))
    out = {}
    for pc,blob,value in [
        (0x5a887d0,base,None),(0x5a887f6,rich,None),
        (0x36abb24,base,255),(0x36abce3,base,None),
        (0x36abe40,base,None),(0x36abefa,bundle(span(),header=b'\x91\xce\x02\xfa\xf0\x81'),50_000_001),
        (0x36abf0a,base,None),(0x38d8434,base,90),(0x38d84f9,rich,2),
        (0x38d855e,rich,1),(0x38d85c4,rich,2),(0x38d96fc,bundle(span(2)),2),
        (0x59233ba,rich,2),(0x5923416,rich,2),(0x5923476,rich,None),
        (0x4e1c68a,base,0),(0x2eabb62,base,0x5830),(0x5079d6c,rich,2),
    ]:
        op = ops[pc]
        raw = bytearray(op.bytes)
        if value is None:
            assert op.mnemonic.startswith('j') and op.mnemonic!='jmp'
            raw[int(raw[0]==15)] ^= 1
        else:
            raw[op.imm_offset:op.imm_offset+op.imm_size] = value.to_bytes(op.imm_size,'little')
        patch = {pc+i:v for i,v in enumerate(raw) if v!=op.bytes[i]}
        assert len(patch)==1,hex(pc)
        baseline = run.fixture(blob)
        run.set_code_patch(patch)
        try:
            changed = run.fixture(blob)
        finally:
            run.set_code_patch({})
        assert changed!=baseline,hex(pc)
        assert changed[-1]==baseline[-1]
        out[hex(pc)] = dict(raw=raw.hex(),input=blob.hex(),baseline=baseline,changed=changed)
    return out


if __name__=='__main__':
    im = load_image()
    run,native = Mempool(im),Action(im)
    write = sys.argv[1:]==['--write']
    counts = tables(run,write)
    n = actions(native,write)
    result,ops = check_image(run,native)
    result.update(counts=counts, message_pack_cases=n,
                  tables={name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                          for name in ('decisions.tsv','actions.tsv')},
                  controls=controls(run,ops))
    data = (json.dumps(result,indent=2)+'\n').encode()
    path = HERE/'records.json'
    if write:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,counts,n,'action cases',result['steps'],'steps',
          result['visited'],'visited',len(result['controls']),'controls')
