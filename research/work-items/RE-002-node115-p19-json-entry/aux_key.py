"""Print the start of serialize_field 0x5670ba0 and the 3-byte key its LEA names (0x5670baf - 0x4d465e4)."""
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "tools")]
from target import Target
t = Target()
code = t.at(0x5670ba0, 26)
disp = int.from_bytes(code[11:15], "little", signed=True)
key = 0x5670baf + disp
print(code.hex(), hex(key), t.at(key, 3), "edx =", code[16])
