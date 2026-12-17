"""Recheck target instructions, dependencies and output-sensitive mutations."""
import hashlib
import importlib.util
import json
import sys

from cases import table, attachment, observe
from convert import Converter, ROOT, SHA256, KEY, load_image

BASE = ROOT.parent/'RE-012-node115-gossip-nv-session'
spec = importlib.util.spec_from_file_location('receiver',BASE/'verify.py')
receiver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(receiver)
receiver.SLOTS = {
    0x64e87f0:0x36abb10, 0x64e0ad8:0x1536a90, 0x64e0148:0x5cda910,
    0x64e0150:0x5cdad40, 0x64df9d8:0x632b660, 0x64df9e0:0x632b7b0,
    0x64df9e8:0x632b480, 0x64e4d08:0x2eabb50, 0x64ebb70:0x5962770,
    0x64df588:0x635a7a0,
}
receiver.REF = {
    0x4fad3e3:0x64e87f0, 0x4fad468:0x4f32560, 0x4fad4a6:0x1a2,
    0x4fad4b0:0x4fad3f0, 0x4fad4fc:72, 0x4fad58b:0x64ebb70,
    0x4fad5c8:40, 0x36abb24:135, 0x36abc6b:0x64e0148, 0x36abc9a:0x64e0150,
    0x36abcd5:0x64e0ad8, 0x36abced:126, 0x36abe33:0x32679a0,
    0x36abff3:0x38d8420, 0x36ac00e:360, 0x36ac0c6:0x1a2,
    0x1536b31:28, 0x1536b50:34, 0x1536b5a:1, 0x1536ba4:0x64df9d8,
    0x1536cba:0x64df9e0, 0x1536db4:0x64df9e8, 0x1536e9a:0x64e0148,
    0x1536ec6:0x64e0150, 0x1536f14:0x14cca30,
    0x38d8634:0x38d96c0, 0x38d9829:0x36b6980, 0x36b69d8:0x32a6050,
    0x4e09ade:0x1000400, 0x4e09af5:0x4d6d890, 0x4d6d9d8:0x916910, 0x4d6da01:0x52af290,
    0x52af349:0x531d660, 0x52af479:0x531d660, 0x531d6d4:0x92,
    0x531d71c:0x53228f0, 0x531d7dc:16, 0x531d7eb:0x53cad70,
    0x53cade6:0x9251f0, 0x53cae0d:0x52a3940, 0x53cae28:0x9251fe,
    0x53cae63:20, 0x53cae6b:0x64e4d08, 0x53cae89:0x925209, 0x53caead:0x57d00b0,
    0x52a39fb:0x59230d0, 0x52a3a49:0x59230d0, 0x592317e:0x53d7120,
    0x5923233:0x4d84400, 0x59232b1:0x57d00b0, 0x59232d5:0x59d83a0,
    0x5075ed1:0x4e1c250, 0x5075f05:0x53caf10, 0x5075ff6:0x4e1c250,
    0x5076032:0x53caf10, 0x53caf47:0x9251f0, 0x53caf5b:0x5090810,
    0x53caf74:0x9251fe, 0x53caf85:0x506d150, 0x53caf96:24,
    0x53caf9a:0x925209, 0x53cafae:0x5079ee0, 0x5097a7a:0x4d89700,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def controls(run,ops):
    rows = [(KEY,attachment(7,28,0x102030405060708))]
    baseline = observe(run,rows)
    result = {}
    # Each replacement affects one encoded byte. Keep owners and all
    # buffer bounds valid, even for deliberately malformed encodings.
    for pc,value in [
        (0x36abb24,255),(0x4fad4a6,419),(0x36ac0c6,419),
        (0x531d6d4,0x91),(0x53cad9c,2),(0x53caded,13),
        (0x53cae2f,10),(0x53cae63,19),(0x53cae90,16),
        (0x5923192,2),(0x5923242,2),(0x59232c0,1),
        (0x5075ec6,31),(0x53caf53,13),(0x53caf80,10),
        (0x53caf96,16),(0x53cafa6,16),
    ]:
        op = ops[pc]
        raw = bytearray(op.bytes)
        raw[op.imm_offset:op.imm_offset+op.imm_size] = value.to_bytes(op.imm_size,'little')
        patch = {pc+i:v for i,v in enumerate(raw) if v!=op.bytes[i]}
        assert len(patch)==1,hex(pc)
        run.set_code_patch(patch)
        try:
            changed = observe(run,rows,value if pc==0x4fad4a6 else 0x1a2)
        finally:
            run.set_code_patch({})
        assert changed[3:]!=baseline[3:],hex(pc)
        result[hex(pc)] = dict(raw=raw.hex(),tags=changed[1],field=changed[3],wire=changed[4])
    return dict(base=baseline,mutations=result)


if __name__=='__main__':
    run = Converter(load_image())
    write = sys.argv[1:]==['--write']
    counts = table(run,write)
    im = run.image
    for pc,data in [(0x916910,b'signed_action_bundles'),
                    (0x9251f0,b'signed_actionsbroadcasterbroadcaster_nonce'),
                    (0x45a144,b'type'),(0x45a204,b'noop')]:
        assert receiver.read(im,pc,len(data))==data,hex(pc)
    result,ops = receiver.evidence(run)
    result.update(counts=counts,controls=controls(run,ops),
                  observations=digest((ROOT/'writer.jsonl').read_bytes()))
    path = ROOT/'records.json'
    data = (json.dumps(result,indent=2)+'\n').encode()
    if write:
        path.write_bytes(data)
    assert path.read_bytes()==data
    print(SHA256,counts,result['steps'],'steps',result['visited'],'visited',
          len(result['controls']['mutations']),'controls')
