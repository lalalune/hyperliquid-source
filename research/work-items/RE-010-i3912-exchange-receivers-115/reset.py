"""Read the full Exchange buffer after BB(b), including adjacent latch bytes."""
import hashlib
from contract import LAYOUTS, OUT, Rig, S, SHA, S_SIZE, VOTE, require, words, x

def main():
    print(SHA)
    rig = Rig(x.load_image(expected=SHA))
    for label, (handler, _, _, _) in LAYOUTS.items():
        off = 0x4328 if label == 'C' else 0x37b8
        for latch in [0, 1]:
            for flags in [0, (1 << 64)-1, 0x123456789abcdef0]:
                rig.begin()
                m = rig.memory
                data = bytearray([0xa5]*S_SIZE)
                data[off:off+32] = words(flags, 1, flags, flags ^ 42)
                data[off+34] = latch
                m.put_bytes(S, bytes(data))
                m.put_bytes(VOTE, words(95, (1 << 63)+5, 0))
                m.put_bytes(OUT, bytes(0x70))
                rig.run(handler, {x.RDI: OUT, x.RSI: VOTE, x.RDX: S})
                require(m.read(OUT, 2) == 0x1a2, 'status')
                data[off:off+32] = bytes(32)
                require(m.bytes_at(S, S_SIZE) == data, 'state')
                print(f'{handler:#x} +{off:#x} {latch} {flags:#x}', hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
