"""Static delimiter branch projection for #115. No target execution."""
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check import Image, DIGEST, collect

data = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == DIGEST
image = Image(data)
collect(image)
ins = {}
for start, stop, spans in [
    (0x1db9350, 0x1db94b3, [(0x1db9350, 0x1db94b3)]),
    (0x1f5ab90, 0x1f5c340, [(0x1f5abbe,0x1f5abc8), (0x1f5aca7,0x1f5ad05),
                             (0x1f5af60,0x1f5afdd), (0x1f5b714,0x1f5b71c)])]:
    assert image.fdes[start] == stop
    print("FDE", hex(start), hex(stop), sha256(image.read(start,stop-start)).hexdigest())
    for i in image.insns(start,stop):
        ins[i.address] = i
        if any(a <= i.address < b for a,b in spans):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())

def imm(a):
    return ins[a].operands[-1].imm

assert imm(0x1f5acaf) == 0x1db9350 and imm(0x1f5b717) == 0x1d77b70
space = imm(0x1db9372)
assert space == imm(0x1f5abbe)
end = imm(0x1db93d0)
quote = imm(0x1db93e9)
comma = imm(0x1db93fa)
colon = imm(0x1f5afb0)
assert end == imm(0x1db946c) and quote == imm(0x1db9455)
eof = imm(0x1db93a6)
bad_colon = imm(0x1f5be63)
for empty, check in zip([0xad63,0xadda,0xae3d,0xaeeb,0xaf6b,0xb097,0xb0ef],
                        [0xb130,0xafdd,0xb191,0xb2e2,0xafb0,0xb249,0xb28f]):
    a, b = 0x1f50000 + empty, 0x1f50000 + check
    assert ins[a].mnemonic == "jae" and imm(imm(a)) == eof
    assert imm(b) == colon and ins[b+4].mnemonic == "jne" and imm(imm(b+4)) == bad_colon
    for va in (a,imm(a),b,b+4,imm(b+4)):
        i = ins[va]
        print(f"{va:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

def cases(mask):
    for b in [None,*range(256)]:
        suffix = b"" if b is None else bytes([b])
        x = None if b is None or mask >> b & 1 else b
        key = "key" if x == quote else imm(0x1db93ef)
        yield suffix, eof if x is None else "missing User" if x == end else key
        prefix = b'"x":0'
        yield prefix+suffix, eof if x is None else "missing User" if x == end else (
            imm(0x1db9447) if x == comma else imm(0x1db9485))
        yield prefix+b','+suffix, imm(0x1db9447) if x is None else (
            imm(0x1db9472) if x == end else "key" if x == quote else imm(0x1db9493))
        for name in (b'user', b'action', b'id', b'is_frontend', b'expires_after', b'broadcaster', b'x'):
            yield b'"'+name+b'"'+suffix, eof if x is None else "value" if x == colon else bad_colon
    yield b' "user":0,\n"action":0,"id"\t:0,"is_frontend":0,"broadcaster":0\r}abc', "ok 3"

inputs, expected = zip(*cases(space))
actual = subprocess.check_output([sys.argv[1]], text=True,
                                 input="".join(s.hex()+"\n" for s in inputs)).splitlines()
assert len(actual) == len(expected)
for s, obs, want in zip(inputs,actual,expected):
    assert obs == str(want), (s,obs,want)
print("RE-005", DIGEST, "matched",len(actual),"/",len(expected))
diff = sum(str(y) != obs for (_,y),obs in zip(cases(space ^ (1<<9)),actual))
assert diff == 10
print("control: clearing tab in projected whitespace mask disagrees on",diff)
