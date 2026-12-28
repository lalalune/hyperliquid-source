import hashlib
import json
import sys
from pathlib import Path

p = Path(__file__).parent
d = Path(sys.argv[1])
elf = Path(sys.argv[2]).read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
start = 0x4556c50
target = elf[start-0x1000:0x4556d6b-0x1000]
body = (d / "1.bin").read_bytes()
assert body == target and len(body) == 283
call = 0x3c42437
disp = int.from_bytes(elf[call-4095:call-4091], 'little', signed=True)
assert elf[call-4096] == 0xe8 and call+5+disp == start
assert body[:-1] + b'\x00' != target
# Displacement from the indexed compare, including initial index -1.
def word(va):
    return int.from_bytes(elf[va-4096:va-4092], 'little', signed=True)
first = word(0x3c423e9) + 4 * word(0x3c423d9)
assert first == 0x2c8
assert word(0x3c423cd) == 0x2f6 and word(0x3c4241d) == 0x2f8
node = bytearray(0x2f8)
node[first:first+4] = (50).to_bytes(4, 'little')
assert int.from_bytes(node[first+4:first+8], 'little') != 50
print("tree first", hex(first), "wrong +4 misses 50")
for name, data in {
    'source.hex': body.hex(),
    'result.json': json.dumps(dict(target_sha256=sha(elf), label='VecDeque::binary_search_by (u32, 64-byte payload)',
        dependency='rust-alloc', caller=hex(call), start=hex(start), size=len(body),
        source='source.hex', offset=0, source_sha256=sha(body), target_body_sha256=sha(target),
        raw_equal=True, masks=[], registration='already covered', membership_cases=12420), indent=2)
}.items():
    path = p / name
    if path.exists():
        assert path.read_text(encoding="utf-8") == data + '\n'
    else:
        path.write_text(data + '\n', encoding="utf-8")
    print(name, sha(data.encode()))
