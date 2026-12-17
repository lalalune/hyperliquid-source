"""Compare the call-selected core dependency, without operand normalization."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

obj = sys.argv[1]
target = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
source = Path("src/bincode-fork/src/peers.rs")
relocs = subprocess.check_output(["objdump", "-r", obj], text=True).split("\n\n")
caller, = [r for r in relocs if "PeerSet9from_wire17" in r.strip().split("\n")[0] and "insertion_sort" in r]
edge, = [r for r in caller.splitlines() if "insertion_sort" in r]
symbol = edge.split()[2].split("-")[0]
section = ".text." + symbol
assert not any("[" + section + "]" in r for r in relocs)
out = Path(obj).with_suffix(".bin")
subprocess.run(["objcopy", "-O", "binary", "-j", section, obj, out], check=True)
body = out.read_bytes()
assert len(body) == 188
print("compiler hex", body.hex())
for va, call in [(0x53ef680, 0x4de6306), (0x26ca410, 0x2dd2a76)]:
    offset = va - 0x1000
    raw = target[offset:offset+188]
    ins = target[call-0x1000:call-0x1000+5]
    assert ins[0] == 232 and call + 5 + int.from_bytes(ins[1:], "little", signed=True) == va
    assert raw == body and raw != bytes([body[0]^1])+body[1:]
    print(json.dumps(dict(va=hex(va), file_offset=hex(offset), size=len(body),
        call_va=hex(call), label=symbol, dependency="core", section_offset=0,
        target_sha256=sha(target), source_sha256=sha(source.read_bytes()),
        raw_equal=True, one_bit_rejected=True, body_sha256=sha(body)),sort_keys=True))
