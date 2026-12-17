"""RE-006 static quote → advance edges. Run from repository root."""
import hashlib
import subprocess
from pathlib import Path

import capstone

node = Path("artifacts/node/115/hl-node")
data = node.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-006 #115", digest, "capstone", capstone.__version__)
frames = subprocess.check_output(["readelf", "-wf", node], text=True)
relocs = subprocess.check_output(["readelf", "-Wr", node], text=True)
slot = next(row for row in relocs.splitlines() if row.startswith("00000000064e8690 "))
assert "R_X86_64_RELATIVE" in slot and slot.endswith("3c11290")
print(slot)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def edge(body, base, quote, advance, callee, spot, log):
    ins = list(md.disasm(body, base))
    assert sum(i.size for i in ins) == len(body)
    by_va = {i.address: i for i in ins}
    call = by_va[quote]
    assert call.mnemonic == "call"
    if spot:
        assert call.bytes[:2] == b"\xff\x15"
        assert quote + call.size + call.disp == 0x64e8690
    else:
        assert call.op_str == "0x46df820"
    branch = by_va[quote + (9 if spot else 58)]
    assert branch.mnemonic == ("je" if spot else "jne")
    dest = branch.operands[0].imm
    assert dest == advance - 21
    assert by_va[advance].mnemonic == "call" and by_va[advance].op_str == hex(callee)
    assert by_va[advance + 10].op_str == "qword ptr [rax], 2"
    if log:
        for i in ins:
            if quote <= i.address <= branch.address or dest <= i.address <= advance + 10:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return branch.address


for base, end, quote, advance, callee, spot in [
    (0x5a305e0, 0x5a31262, 0x5a30a8c, 0x5a311d1, 0x5a145d0, False),
    (0x5a33760, 0x5a343e2, 0x5a33c0c, 0x5a34351, 0x5a13910, False),
    (0x5a31640, 0x5a321b9, 0x5a31a6b, 0x5a3218a, 0x5a13f70, True),
    (0x5a32be0, 0x5a33759, 0x5a3300b, 0x5a3372a, 0x5a14c30, True),
]:
    print(next(row for row in frames.splitlines() if f"pc={base:016x}..{end:016x}" in row))
    body = data[base-4096:end-4096]
    args = base, quote, advance, callee, spot
    branch = edge(body, *args, True)
    for va in [branch + 1, advance + 1]:
        changed = bytearray(body)
        changed[va-base] ^= 1
        try:
            edge(bytes(changed), *args, False)
        except AssertionError:
            print("rejected bit flip", hex(va))
        else:
            raise ValueError("mutation survived")
