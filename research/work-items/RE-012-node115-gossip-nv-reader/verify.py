"""Bind the nested NV read and timer schedules to the pinned #115 ELF."""
import hashlib
import importlib.util
import json
import struct
import sys

from reader import HERE, Reader, tables, load_image, SHA256
from nested import Nested, nested

BASE = HERE.parent / 'RE-012-node115-gossip-nv-channel'
spec = importlib.util.spec_from_file_location('broadcast', BASE / 'verify.py')
broadcast = importlib.util.module_from_spec(spec)
spec.loader.exec_module(broadcast)
REF = {
    0x5a80710:0x939a34, 0x5a8073f:0x939a44, 0x5a8077c:0x939a54,
    0x5a807cc:0x939a64, 0x5a80c23:0x939a74,
    0x5a808e6:0x93b8f1, 0x5a808f4:13, 0x5a808ff:0x93b8e0,
    0x5a8090d:17, 0x5a80918:10000000, 0x5a8092a:0, 0x5a80931:0,
    0x5a8093a:0x4034000000000000, 0x5a8095e:0x459b70,
    0x5a80a26:0x64e0f70, 0x5a80aa3:0x64b8148, 0x5a80aaa:0x64e0848,
    0x5a80cb9:0x5ab4390, 0x5a80cd6:0x5a80d2b, 0x5a80cf5:0x64e1358,
    0x5a80d03:0x5a80e2e, 0x5a80d21:3, 0x5a80d26:0x5a8128a,
    0x5a80d6b:0x5a80db8, 0x5a80de7:0x5860bb0, 0x5a80dec:18,
    0x5a80df4:0x5a80f35, 0x5a80e31:0x5a45860, 0x5a80e3a:0x5a80f79,
    0x5a80eba:0x5a80ff1, 0x5a80f30:0x5a808d8, 0x5a80f5d:0x5ab5b50,
    0x5a80fa4:0x64e0178, 0x5a80fb3:0x4326d0, 0x5a80fc2:0x5aa9050,
    0x5a810b0:0x434e56, 0x5a810e3:0x5c8b7a0, 0x5a811ce:0x430cde,
    0x5a811dd:0x64e0ae8, 0x5a81234:0x5a50650,
    0x5a45867:3, 0x5a45877:5, 0x5a4587c:3, 0x5a458ae:0x5a462f0,
    0x5a458fb:0x5a52490,
    0x5ab43f1:0, 0x5ab43f5:0x5ab46f9, 0x5ab4420:0x4044000000000000,
    0x5ab4732:5, 0x5ab4746:0x5ab3a50, 0x5ab4777:4,
    0x5ab4c02:0x5ab4d9d, 0x5ab51cd:0x64e0f70, 0x5ab53f8:0x5ab3a50,
    0x5ab5407:0x5ab542f, 0x5ab5421:0x64e1358, 0x5ab5433:0x5ab5846,
    0x5ab547a:0x5a52490, 0x5ab5483:0x5ab54d1, 0x5ab54a9:0x64e0178,
    0x5ab54b8:0x4326d0, 0x5ab54c7:0x5aa9050, 0x5ab56fa:4000000,
    0x5ab5741:0x93c5de, 0x5ab574f:14, 0x5ab5776:0x4034000000000000,
    0x5ab5795:0x459b70, 0x5ab5868:5, 0x5ce9843:0x94d332, 0x5ce984a:20,
    0x5ce953e:0x64e0858,
}


def evidence(run,inner):
    broadcast.REF.update(REF)
    broadcast.TABLES.update({
        0x939a34:[0x5a80ef9,0x5a80818,0x5a8080b,0x5a80720],
        0x939a44:[0x5a8074f,0x5a80837,0x5a80825,0x5a80762],
        0x939a54:[0x5a8078c,0x5a8085b,0x5a80849,0x5a807ad],
        0x939a64:[0x5a807dc,0x5a8087f,0x5a8086d,0x5a80bc5],
        0x939a74:[0x5a80c33,0x5a81344,0x5a81335,0x5a80ca2],
    })
    broadcast.SLOTS.update({0x64e0178:0x5ce9840, 0x64e1358:0x5ce94c0,
                            0x64e0848:0x5cf2b50, 0x64e0f70:0x15ed960})
    counts = [dict(steps=m.steps,visited=len(m.seen)) for m in (run.machine,inner.machine)]
    run.machine.cache.update(inner.machine.cache)
    run.machine.seen.update(inner.machine.seen)
    run.machine.steps += inner.machine.steps
    result,ops = broadcast.evidence(run)
    result['frame_and_exact_read_runs'] = counts
    loc = run.image.location(0x64b8148,run.image.relative())
    assert loc[0].endswith('base/src/lu.rs') and loc[1:] == (35,15)
    result['locations']['0x64b8148'] = loc
    for va, value in [
        (0x459b70, struct.pack('<d',20.0)), (0x93b8e0,b'gossip stream msgnv_stream_msg'),
        (0x93c5de,b'tcp_read_exact'), (0x94d332,b'deadline has elapsed'),
        (0x4326d0,b'\x0clu::timeout \xc0\x02: \xc0\0'),
        (0x434e56,b'(client_block_reader error, ending task: \xc0\0'),
        (0x430cde,b'\xc0\n WARN >>> \xc0\x04 @@ \xc0\x1d @@ [tcp_stream.peer_addr(): \xc0\x03]\n\n\0')]:
        assert broadcast.read(run.image,va,len(value)) == value, hex(va)
    return result,ops


def controls(run,inner,ops):
    out = {}
    for pc,runner,params,imm in [
        (0x5a80d03,run,('pe',),None),
        (0x5a45867,run,('t',False,5),4),
        (0x5a45877,run,('t',False,5),4),
        (0x5a80eeb,run,('ae',True),None),
        (0x5963ad2,run,('ae',),None),
        (0x5ab542f,inner,('ht',False,5),2),
        (0x5ab547f,inner,('he',False,5),1),
        (0x5ab5483,inner,('he',False,5),None),
    ]:
        op = ops[pc]
        raw = bytearray(op.bytes)
        if imm is None:
            assert op.mnemonic.startswith('j') and op.mnemonic!='jmp'
            raw[int(raw[0]==15)] ^= 1
        else:
            raw[-1] = imm
        patch = {pc+i:b for i,b in enumerate(raw) if op.bytes[i] != b}
        assert len(patch) == 1
        baseline = runner.run_plan(*params)
        runner.set_code_patch(patch)
        try:
            changed = runner.run_plan(*params)
        finally:
            runner.set_code_patch({})
        assert changed != baseline,hex(pc)
        out[hex(pc)] = dict(bytes=raw.hex(), baseline=baseline, changed=changed)
    for seconds in (10,30):
        baseline = inner.run_plan('ht',False,5)
        inner.memory.statics[0x459b70] = int.from_bytes(struct.pack('<d',seconds),'little')
        try:
            changed = inner.run_plan('ht',False,5,seconds)
        finally:
            del inner.memory.statics[0x459b70]
        assert f'arm_body{seconds}.0' in changed[2] and f'arm{seconds}.0' in changed[2]
        out[f'0x459b70-{seconds}'] = dict(bytes=struct.pack('<d',seconds).hex(),
                                        baseline=baseline,changed=changed)
    return out


if __name__ == '__main__':
    im = load_image()
    run = Reader(im)
    inner = Nested(im)
    write = sys.argv[1:] == ['--write']
    counts = tables(run,write)
    exact = dict(nested(inner))
    result,ops = evidence(run,inner)
    result.update(counts=counts, exact_read=exact, controls=controls(run,inner,ops),
                  schedules_sha256=hashlib.sha256((HERE/'decisions.tsv').read_bytes()).hexdigest())
    data = (json.dumps(result,indent=2)+'\n').encode()
    path = HERE/'records.json'
    if write:
        path.write_bytes(data)
    assert path.read_bytes() == data
    print(SHA256,counts,len(exact),'nested',result['steps'],'steps',
          result['visited'],'visited',len(result['controls']),'controls')
