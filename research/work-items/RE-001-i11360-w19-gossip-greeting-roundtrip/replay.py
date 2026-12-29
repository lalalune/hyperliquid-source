#!/usr/bin/env python3
"""MIT. Offline authored codec model vs interpreted #115; never invokes the ELF."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X

MIN = 1 << 63
BASE = X.HEAP_BASE
OUT, VALUE, ENC, DATA, REF = [BASE + n for n in (0x100, 0x400, 0x800, 0x1000, 0x1800)]

def require(ok, message):
    if not ok:
        raise ValueError(message)

def machine(image, patches=None):
    m = X.Machine(image, patches=patches)
    m.real = frozenset([0x2cd79c0, 0x5821150, 0x5822490, 0x5822700])
    # Only external helper used by the selected reply decoder: byte copying.
    def copy(q):
        dst, src, size = (q.regs[r] for r in (X.RDI, X.RSI, X.RDX))
        q.memory.put_bytes(dst, q.memory.bytes_at(src, size))
        q.regs[X.RAX] = dst
    for slot in (0x64e7f70, 0x64e7f78):
        m.memory.statics[slot] = image.relative()[slot]
    m.memory.statics[0x64df508] = 0xf0000000
    m.slots[0xf0000000] = copy
    return m

def encode(image, value, reply=False, patches=None):
    m = machine(image, patches)
    m.memory.put_bytes(ENC, struct.pack('<QQQQQ', 0, 0, 16, DATA, 0))
    if reply:
        require(value in (2, 3, 4, 5), 'unit reply only')
        m.memory.write(VALUE, 8, MIN + value - 1)
        entry, arg = (0x2cd6de0 if value == 3 else 0x5820410), VALUE
    else:
        m.memory.put_bytes(VALUE, bytes(value))
        m.memory.write(REF, 8, VALUE)
        entry, arg = 0x2cd8270, REF
    m.run(entry, {X.RDI: OUT, X.RSI: arg, X.RDX: ENC})
    require(m.memory.read(OUT, 8) == 8, 'encode success tag')
    return m.memory.bytes_at(DATA, m.memory.read(ENC + 32, 8))

def decode(image, wire, limit=1000, reply=False, patches=None):
    m = machine(image, patches)
    m.memory.put_bytes(DATA, wire)
    if reply:
        m.run(0x5821aa0, {X.RDI: OUT, X.RSI: DATA, X.RDX: len(wire), X.RCX: 1, X.R8: limit})
        niche = m.memory.read(OUT, 8)
        if niche == MIN + 5:
            return {'tag': m.memory.read(OUT + 8, 1), 'ok': False}
        require(MIN + 1 <= niche <= MIN + 4, 'unit reply result')
        return {'tag': 18, 'ok': True, 'kind': niche - MIN + 1,
                'consumed': m.memory.read(OUT + 160, 8)}
    m.memory.put_bytes(ENC, struct.pack('<QQQQQ', 1, limit, DATA, len(wire), 0))
    m.run(0x2ce1590, {X.RDI: OUT, X.RSI: ENC})
    tag = m.memory.read(OUT, 1)
    row = {'tag': tag, 'ok': tag == 18, 'consumed': m.memory.read(ENC + 16, 8) - DATA,
           'charged': m.memory.read(ENC + 32, 8)}
    if tag == 18:
        row['fields'] = list(m.memory.bytes_at(OUT + 1, 2)) + [0]
    return row

def model(wire, limit):
    """Independent protocol-level prefix decoder; charge separately from wire length."""
    pos, charged = 0, 0
    def end(tag, fields=None):
        row = dict(tag=tag, ok=tag == 18, consumed=pos, charged=charged)
        if fields is not None:
            row['fields'] = fields
        return row
    charged += 1
    if charged > limit:
        return end(2)
    if not wire:
        return end(0)
    flag = wire[0]
    pos = 1
    if flag > 1:
        return end(8)
    fields = [flag]
    for maximum in (1, 0):
        charged += 4
        if charged > limit:
            return end(2)
        if pos == len(wire):
            return end(0)
        marker = wire[pos]
        pos += 1
        if marker <= 250:
            value = marker
        elif marker in (251, 252):
            width = {251: 2, 252: 4}[marker]
            if len(wire) - pos < width:
                return end(0)
            value = int.from_bytes(wire[pos:pos + width], 'little')
            pos += width
        else:
            return end(3)
        if value > maximum:
            return end(5)
        fields.append(value)
    return end(18, fields)

def frame(payload):
    return len(payload).to_bytes(4, 'big') + b'\x00' + payload

def target_frame(image, payload, patches=None):
    """Interpret initial sender through payload copy, stop before I/O or timing."""
    require(0 < len(payload) < 1025, 'uncompressed short-frame scope')
    class FrameReady(Exception):
        pass
    m = machine(image, patches)
    state, stream, allocation = BASE + 0x3000, BASE + 0x4000, BASE + 0x5000
    m.memory.put_bytes(state, bytes(0x320))
    m.memory.put_bytes(stream, bytes(0x98))
    m.memory.write(stream+0x90, 4, 4001)
    m.memory.put_bytes(DATA, payload)
    m.memory.write(state+0x10, 8, stream)
    m.memory.write(state+0x18, 8, DATA)
    m.memory.write(state+0x20, 8, len(payload))
    def alloc(q):
        require(q.regs[X.RDI] == len(payload)+5, 'exact frame allocation')
        q.regs[X.RAX] = allocation
    def copy(q):
        require((q.regs[X.RDI],q.regs[X.RSI],q.regs[X.RDX]) ==
                (allocation+5, DATA, len(payload)), 'exact body copy')
        q.memory.put_bytes(allocation+5, q.memory.bytes_at(DATA,len(payload)))
        raise FrameReady()
    m.memory.statics[0x64df480] = 0xf0000010
    m.slots[0xf0000010] = alloc
    m.slots[0xf0000000] = copy
    try:
        m.run(0x2b7a290,{X.RDI:state,X.RSI:BASE+0x6000})
    except FrameReady:
        require(0x2b7a79e in m.seen, 'payload copy stop site')
        return m.memory.bytes_at(allocation,len(payload)+5)
    raise ValueError('frame prefix did not reach copy')

def measure(image):
    rows = []
    frame_rows = []
    for flag in range(2):
        for group in range(2):
            authored = bytes([flag, group, 0])
            target = encode(image, (flag, group))
            require(target == authored, 'target writer differs from authored greeting')
            tf = target_frame(image, target)
            require(tf == frame(authored), 'greeting frame')
            frame_rows.append(dict(payload=target.hex(), frame=tf.hex()))
            for name, wire in [('compact', authored), ('u16-enums', bytes([flag, 251, group, 0, 251, 0, 0])),
                               ('u32-enums', bytes([flag, 252, group, 0, 0, 0, 252, 0, 0, 0, 0])),
                               ('suffix', authored + b'\x7f')]:
                for limit in (0, 1, 4, 5, 8, 9, 1000):
                    actual = decode(image, wire, limit)
                    require(actual == model(wire, limit), f'greeting {wire.hex()} limit {limit}: {actual}')
                    rows.append(dict(name=f'{flag}-{group}-{name}', payload=wire.hex(), limit=limit, result=actual))
    for name, wire in [('empty', b''), ('bool-only', b'\x01'), ('missing-id', b'\x01\x00'),
                       ('invalid-bool', b'\x02\x00\x00'), ('invalid-group', b'\x01\x02\x00'),
                       ('invalid-id', b'\x01\x00\x01'), ('short-u16', b'\x01\xfb\x00'),
                       ('wrong-u32-type', b'\x01\xfd')]:
        actual = decode(image, wire)
        require(actual == model(wire, 1000), f'{name}: {actual}')
        rows.append(dict(name=name, payload=wire.hex(), limit=1000, result=actual))
    replies = []
    for kind in (2, 3, 4, 5):
        target = encode(image, kind, reply=True)
        require(target == bytes([kind]), 'unit reply encoder')
        tf = target_frame(image,target)
        require(tf == frame(bytes([kind])), 'reply frame')
        frame_rows.append(dict(payload=target.hex(),frame=tf.hex()))
        for wire in (target, b'\xfb' + bytes([kind, 0]), b'\xfc' + bytes([kind, 0, 0, 0]), target + b'\x7f'):
            result = decode(image, wire, reply=True)
            consumed = len(wire) - (1 if wire == target + b'\x7f' else 0)
            require(result == dict(tag=18, ok=True, kind=kind, consumed=consumed), 'reply decode')
            replies.append(dict(payload=wire.hex(), frame=frame(wire).hex(), result=result))
    for wire, limit, tag in [(b'',1000,0), (b'\x06',1000,5), (b'\x02',3,2)]:
        result = decode(image, wire, limit, reply=True)
        require(result == dict(tag=tag, ok=False), 'reply error')
        replies.append(dict(payload=wire.hex(), limit=limit, result=result))
    controls = []
    require(target_frame(image,b'\x01\x00\x00', {0x2b7a72d:0x90,0x2b7a72e:0x90,0x2b7a72f:0x90}) != frame(b'\x01\x00\x00'), 'endian control')
    controls.append(dict(va='0x2b7a72d', original_hex='410fcd', replacement_hex='909090', detected=True))
    cases = [(0x2cd82b8, 1, lambda patch: encode(image,(1,0),patches=patch) != b'\x01\x00\x00'),
             (0x2ce15e1, 1, lambda patch: decode(image,b'\x01\x00\x00',patches=patch)['ok'] is False),
             (0x2cd79d7, 5, lambda patch: decode(image,b'\x01\x00\x00',9,patches=patch)['ok'] is False)]
    for va, byte, check in cases:
        require(check({va:byte}), 'mutation not detected')
        controls.append(dict(va=hex(va), original=image.blob[image.offset(va)], replacement=byte, detected=True))
    return dict(target_sha256=X.SHA256, greeting_rows=rows, reply_rows=replies, frame_rows=frame_rows, mutation_controls=controls,
                totals=dict(greeting=len(rows), reply=len(replies), frames=len(frame_rows), mutations=len(controls)))

def static_evidence(image):
    """Fresh ELF bytes, real FDE bounds and relocations; no imported narrative as oracle."""
    import capstone
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fdes = []
    for entry in (0x2cd8270, 0x2ce1590, 0x2cd79c0, 0x5822490, 0x5822700,
                  0x2cd6de0, 0x5820410, 0x5821150, 0x5821aa0, 0x2b7a290):
        lo, hi = image.exact_fde(entry)
        raw = bytes(image.blob[image.offset(lo):image.offset(lo) + hi - lo])
        fdes.append(dict(start=hex(lo), end=hex(hi), length=len(raw),
                         sha256=hashlib.sha256(raw).hexdigest()))
    spans = [(0x2b6804e,0x2b68070), (0x2b7a2de,0x2b7a2fe),
             (0x2b7a4b2,0x2b7a4d0), (0x2b7a72d,0x2b7a73e),
             (0x2b7a751,0x2b7a767), (0x2b7a78e,0x2b7a7a4),
             (0x2ad1774,0x2ad17b1), (0x2ad1d8f,0x2ad1da4),
             (0x2ad1dc2,0x2ad1dd8), (0x2ad1ded,0x2ad1e00),
             (0x5a67ab1,0x5a67ad3), (0x2cd828a,0x2cd82c7),
             (0x2ce171f,0x2ce1729), (0x582059f,0x58205a8)]
    windows = []
    for lo, hi in spans:
        # Decode from the containing FDE start so a clipped instruction cannot
        # become a misleading alternate stream.
        start, end = image.fde(lo)
        raw = bytes(image.blob[image.offset(start):image.offset(start)+end-start])
        insns = [i for i in cs.disasm(raw,start) if lo <= i.address < hi]
        require(insns and insns[0].address == lo, f'not an instruction boundary: {lo:x}')
        windows.append(dict(start=hex(lo), instructions=[dict(va=hex(i.address),
                    hex=i.bytes.hex(), asm=i.mnemonic+' '+i.op_str) for i in insns]))
    data = []
    for va, size in [(0x607018,2),(0x935bb4,24),(0x60be64,24),(0x935bfc,24),
                     (0x935bcc,16),(0x60be7c,16),(0x935c14,16)]:
        data.append(dict(va=hex(va), hex=bytes(image.blob[image.offset(va):image.offset(va)+size]).hex()))
    return dict(target_sha256=X.SHA256, coordinate_system='ELF linked virtual addresses',
                fdes=fdes, windows=windows, data=data,
                relative_slots={hex(s):hex(image.relative()[s]) for s in
                                (0x64e7f70,0x64e7f78,0x64e7330,0x64e7348)})

def main():
    image = X.load_image()
    result = measure(image)
    evidence = static_evidence(image)
    ep = HERE / 'static-evidence.json'
    sequence = json.loads((HERE / 'sequence.json').read_text(encoding="utf-8"))
    require(sequence['target_sha256'] == X.SHA256, 'sequence target')
    observed_frames = {row['frame'] for row in result['frame_rows']}
    for step in sequence['steps']:
        if step.get('wire_hex'):
            require(step['wire_hex'] in observed_frames, 'sequence frame not measured')
    for key in ('greeting_hex', 'reply_hex'):
        require(sequence['successful_live_prefix_control'][key] in observed_frames, 'live prefix frame')
    dest = HERE / 'measurements.json'
    if '--record' in sys.argv:
        dest.write_text(json.dumps(result, indent=2) + '\n', encoding="utf-8")
        ep.write_text(json.dumps(evidence, indent=2) + '\n', encoding="utf-8")
    else:
        require(result == json.loads(dest.read_text(encoding="utf-8")), 'measurement drift')
        require(evidence == json.loads(ep.read_text(encoding="utf-8")), 'static evidence drift')
    print(json.dumps(result['totals'], sort_keys=True))

if __name__ == '__main__':
    main()
