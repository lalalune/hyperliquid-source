"""Compare independent rustc output against complete #115 field visitors."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"json-quoted-value"))
from replay import body, frames, image, codec


def sha(data):
    return hashlib.sha256(data).hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True)


obj = "work/locus-1.o"
source = Path("src/node115-chain-name-codec/src/lib.rs")
[symbol] = [s for s in output("nm", "-S", obj).splitlines() if "locus_field" in s]
print(symbol)
offset, size, kind, name = symbol.split()
section = ".text."+name
assert int(offset, 16) == 0 and kind == "T"
[line] = [s for s in output("objdump", "-h", obj).splitlines() if section in s]
print(line)
length, _, _, start = [int(x, 16) for x in line.split()[2:6]]
candidate = Path(obj).read_bytes()[start:start+length]
assert len(candidate) == int(size, 16) == length
relocations = output("readelf", "-rW", obj)
for line in relocations.splitlines():
    if name in line:
        print(line)
assert ".rela"+section not in relocations and ".rel"+section not in relocations
print("compiler hex", candidate.hex())
results = []
for va in [0x2a6d7a0, 0x3bd3ad0]:
    ops = body(va)
    end = frames[va]["end"]
    target = image.read(va, end-va)
    assert codec.TARGET.read_bytes()[va-4096:end-4096] == target
    assert all(i.mnemonic not in ("call", "jmp") and "rip" not in i.op_str for i in ops.values())
    assert all(i.operands[0].imm in ops for i in ops.values() if i.mnemonic.startswith("j"))
    equal = candidate == target
    print("raw", hex(va), len(target), len(candidate), equal)
    assert equal
    assert ops[va+5].operands[1].imm == 3 and ops[va+3].operands[1].imm == 16
    labels = bytearray()
    for tag in range(16):
        pc = va+15+25*tag
        a, b = ops[pc+3], ops[pc+13]
        assert a.mnemonic == b.mnemonic == "xor"
        labels.extend(a.operands[1].imm.to_bytes(2, "little"))
        labels.append(b.operands[1].imm)
        branch = ops[pc+19]
        if tag < 15:
            assert branch.mnemonic == "je"
            hit = ops[branch.operands[0].imm]
            assert (hit.op_str == "ecx, ecx" if not tag else hit.operands[1].imm == tag)
        else:
            assert branch.mnemonic == "sete" and ops[pc+24].op_str == "cl, dl"
    print("labels", labels.hex())
    probe = ["work/locus-probe"]
    subprocess.run(probe, input=labels, check=True)
    labels[15] ^= 1
    failed = subprocess.run(probe, input=labels, capture_output=True)
    assert failed.returncode and b"assertion" in failed.stderr
    for at in range(length):
        corrupt = bytearray(candidate)
        corrupt[at] ^= 1
        assert corrupt != target
    assert candidate[:-1] != target
    print("rejected corrupt chain label, truncation and", length, "byte mutations")
    results.append(dict(target_sha256=codec.SHA115, va=hex(va), end=hex(end),
                        file_offset=hex(va-4096), size=length, label="locus_field",
                        source=str(source), source_sha256=sha(source.read_bytes()),
                        object_offset=hex(start), section=section, symbol_offset=0,
                        compiler_hex=candidate.hex(), compiler_sha256=sha(candidate),
                        target_body_sha256=sha(target), raw_equal=equal, masks=[],
                        calls=[], external_data=[], body_relocations=[]))
Path("work/locus-results.json").write_text(json.dumps(results, indent=2)+"\n", encoding="utf-8")
