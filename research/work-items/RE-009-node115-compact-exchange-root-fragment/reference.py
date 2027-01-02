"""Independent static checks and reference preimages. Run from repository root."""
import importlib.util
import struct
import sys
from pathlib import Path
from blake3 import blake3

here = Path(__file__).resolve().parent
for directory in ("RE-009-node115-rmp-exchange-direct-leaves","RE-009-node115-rmp-exchange-limit-leaves"):
    packet = here.parent / directory
    sys.path.insert(0,str(packet))
    spec = importlib.util.spec_from_file_location(directory, packet / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.native()
    sys.path.pop(0)
u64 = lambda n: struct.pack("<Q",n)
common = [(12,struct.pack("<d",-0.0)),(17,u64(0x1020304050607080)),(23,b"\x00"),
          (24,u64(2**64-1)),(25,struct.pack("<d",0.125)),(38,b"\x01"),
          (46,b"\x01"),(50,b"\x00"),(55,u64(37))]
lines = []
for freeze in (None,0,0xfedcba9876543210):
    rows = [(str(slot),data) for slot,data in common]
    if freeze is not None:
        rows.append(("13.0",u64(freeze)))
    rows.append(("13.1",u64(int(freeze is not None))))
    for path, data in sorted(rows,key=lambda row: list(map(int,row[0].split(".")))):
        lines.append(f"{freeze} {path} {data.hex()} {blake3(data).hexdigest()}")
expected = "\n".join(lines)+"\n"
if __name__ == "__main__":
    if sys.argv[1:]==["--emit"]: print(expected,end="")
    else:
        if not (expected==(here/"reference.tsv").read_text()):
            raise AssertionError()
        print(f"ten compact native slot bindings and {len(lines)} independent BLAKE3 leaf values matched")
