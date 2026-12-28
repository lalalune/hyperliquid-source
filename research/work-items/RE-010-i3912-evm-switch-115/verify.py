"""RE-010 #3912. From vote ee to field 38 and the three action-65 handlers."""
from pathlib import Path
import runpy

BASE = Path(__file__).resolve().parents[1]
votes = runpy.run_path(str(BASE / 'RE-010-i3912-transfer-switch-115/verify.py'))
arms = runpy.run_path(str(BASE / 'RE-010-node115-dispatch-arm-emulation/emulate.py'))
cp, v, s, read = votes['cp'], votes['v'], votes['s'], votes['wire']['read']
from held import Held, S, SHA, require, words, x

KEY = ('exchange', 38)
NAME = s('evm_enabled')
COPIES = {'A': 'central', 'B': 'timed', 'C': 'recording'}


def options(image):
    action = s('evmUserModify')
    typ = s('type') + action
    for value, code in ((None, 2), (0xc0, 2), (0xc2, 0), (0xc3, 1)):
        if value is None:
            forms = [b'\x81' + typ]
        else:
            forms = [b'\x82' + typ + s('usingBigBlocks') + bytes([value]),
                     b'\x92' + action + bytes([value])]
        for msg in forms:
            data, heap = read(image, msg)
            require(data[:9] == words(0xc7) + bytes([code]) and not heap, 'action 65')
            print(msg.hex(), data[:9].hex())
            yield data[8]


def main():
    image = x.load_image(expected=SHA)
    print(SHA)
    ee = list(votes['decoded'](image, 'ee', 73))
    choices = list(options(image))
    entries = arms['load_entries']()
    machine = arms['make_machine'](image)
    reader = cp['make_reader'](image)
    rig = Held(image)
    for label, copy in COPIES.items():
        layout = 'expanded' if label == 'C' else 'compact'
        off = v.offset(reader.im, v.EXCHANGE[38], layout)
        require(off == arms['COPY_OFFSETS'][copy]['evm_en'], 'shared byte')
        wrapper = entries[copy, 65]['wrapper']
        for old in (0, 1):
            for flag in (0, 1):
                enabled = votes['apply'](rig, label, ee[flag], old, flag, off, off-0xad4)
                trace = []
                raw = v.write_frame(reader, {KEY: rig.memory.bytes_at(S+off, 1)}, rig.memory, layout, trace)
                field, = (r for r in trace if (r['scope'], r['index']) == KEY)
                lo, hi = field['begin'], field['end']
                require(raw[lo-len(NAME):hi] == NAME + bytes([0xc2+enabled]), 'field 38')
                for code in choices:
                    opts = dict(evm_payload=code, evm_enabled=enabled)
                    r = arms['run_generic'](image, copy, wrapper, idx=65, machine=machine, opts=opts)
                    require(r['status'] == 'ok' and r['evm_slot0'] == 0x66, 'neighbor')
                    write = enabled and code != 2
                    calls = set(r['called']) & arms['REAL_HELPERS_BY_INDEX'][65]
                    require(len(calls) == (2 if write else 0), 'entry acquisition')
                    require(r['evm_slot1'] == (code if write else 0x77), 'user row')
                    require(r['out0'] == (14 if enabled else 15), 'wrapper')
                    require(enabled or r['outtag'] == 0x92, 'disabled')
                    print(copy, hex(off), old, enabled, hex(wrapper), code, len(calls),
                          hex(r['evm_slot1']), 'ok' if enabled else '0x92')
    print('12 stores and checkpoint writes, 84 user actions')


if __name__ == '__main__':
    main()
