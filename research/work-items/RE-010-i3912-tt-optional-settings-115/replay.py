"""RE-010 #3912. Model only the #115 action serializer on synthetic TT records."""
from itertools import product
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-005-node115-global-votes'))
from votes import NIL, TARGET, require, setup, signing

WORD = 109
CASES = list(product(range(4), range(3), range(3)))


def setting(buf, offset, choice):
    # n and r absent. Keep the setting at exactly 48 bytes.
    mode, k, c = CASES[choice]
    struct.pack_into('<QQQQQBBB', buf, offset, 0, 0, NIL, 0, 0, k, c, mode)


def fixture(choice):
    buf, objects = setup(WORD, 1)
    # Single-entry rings, retaining the synthetic asset name and scalar enum.
    for pos, stride, skip, index in [(48, 72, 24, (choice+1) % 36), (80, 56, 8, 35-choice)]:
        cap, ptr, head, count = struct.unpack_from('<4Q', buf, pos)
        data = dict(objects)[ptr]
        require((cap, head, count, len(data)) == (1, 0, 1, stride), 'one ring row')
        setting(data, skip, index)
    setting(buf, 0, choice)
    return buf, objects


def capture():
    image = signing.model.load_image(expected=TARGET)
    oracle = signing.Oracle(image)
    index = struct.unpack_from('<i', image.blob, image.offset(0x5fc954)+4*89)[0]
    require(index + 0x5fc954 == 0x28eea5f, 'TT selector')
    rows = []
    for i in range(len(CASES)):
        buf, objects = fixture(i)
        results = []
        for named in (False, True):
            values = []
            for human in (False, True):
                oracle.rig.m.seen.clear()
                value = oracle.wire(WORD-0x86, buf, objects, named, human)
                seen = oracle.rig.m.seen
                require({0x28eea5f, 0x28eeb10, 0x28eeb37, 0x28eeb61, 0x2541380,
                         0x28e1150, 0x250fce0, 0x25124b0} <= seen, 'TT arm and writers')
                choices = [CASES[i], CASES[(i+1) % 36], CASES[35-i]]
                modes = {m for m, _, _ in choices}
                flags = {b for _, *pair in choices for b in pair}
                for tags, absent, nil, present in [
                        (modes, 3, 0x250fd03, 0x250fd07), (flags, 2, 0x25124d2, 0x25124d6)]:
                    require((nil in seen) == (absent in tags), (i, 'nil', hex(nil)))
                    require((present in seen) == bool(tags - {absent}), (i, 'present', hex(present)))
                values.append(value)
            require(values[0] == values[1], 'data mode')
            results.append(values[0])
        rows.append((i, *results))
    for column in (1, 2):
        require(len({r[column] for r in rows}) == 36, 'distinct encodings')
    return signing.table('case compact named', rows)


if __name__ == '__main__':
    print(HERE.name, TARGET)
    data = capture()
    if len(sys.argv) == 2:
        Path(sys.argv[1]).write_text(data, encoding="utf-8")
    else:
        require(data == (HERE / 'settings.tsv').read_text(encoding="utf-8"), 'wire bytes')
    print('36 cases x 2 struct modes x 2 data modes, 144 modeled serializer calls')
