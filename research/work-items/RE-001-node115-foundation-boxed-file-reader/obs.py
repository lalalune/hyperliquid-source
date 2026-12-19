"""Print the node facts behind the AbciStateDe value type. Usage: python3 -B obs.py"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

node = harness.Node()
# JSON visitor 0x1f3d760 (called by serde_json::from_str 0x1d74270, which both readers call):
# invalid_length expectation and the only field name it compares (length 8).
for va, n in ((0x5D2AE8, 0x21), (0x458FC8, 8)):
    print(hex(va), node.read(va, n))
# Field-name immediate compared in 0x1f3d760 at 0x1f3d8d5: movabs rax, 0x65676e6168637865.
code = node.read(0x1F3D8D5, 10)
print("0x1f3d8d5", code.hex(), code[2:].decode())
# Both readers: MessagePack result tag 9 means Ok and the value is one word at +8 of the result.
for start in (0x26A3610, 0x422E410):
    body = node.body(start)
    print(hex(start), len(body), "cmp byte [rsp+0x68], 9:", bytes.fromhex("807c246809") in body)
