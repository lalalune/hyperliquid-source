#!/usr/bin/env python3
import hashlib, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
PACKET = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

EXPECTED_FAMILIES = [{'id': 'c262', 'fde': '0xf19900', 'start': '0x4d4a290', 'end': '0x4d4a2f9', 'call': '0x4d4a2eb', 'call_bytes': 'e8a07fb4ff', 'terminal': '0x4d4a2f0', 'terminal_bytes': '4889d8', 'ret': '0x4d4a2f8', 'ret_bytes': 'c3'}, {'id': 'c263', 'fde': '0xf19920', 'start': '0x4d4a300', 'end': '0x4d4a369', 'call': '0x4d4a35b', 'call_bytes': 'e8307fb4ff', 'terminal': '0x4d4a360', 'terminal_bytes': '4889d8', 'ret': '0x4d4a368', 'ret_bytes': 'c3'}, {'id': 'c264', 'fde': '0xf19940', 'start': '0x4d4a370', 'end': '0x4d4a3d9', 'call': '0x4d4a3cb', 'call_bytes': 'e8c07eb4ff', 'terminal': '0x4d4a3d0', 'terminal_bytes': '4889d8', 'ret': '0x4d4a3d8', 'ret_bytes': 'c3'}, {'id': 'c265', 'fde': '0xf19960', 'start': '0x4d4a3e0', 'end': '0x4d4a454', 'call': '0x4d4a43f', 'call_bytes': 'e84c7eb4ff', 'terminal': '0x4d4a444', 'terminal_bytes': '48c70301000000', 'ret': '0x4d4a453', 'ret_bytes': 'c3', 'store': '0x1'}]
def families_mismatch(families):
    return None if families == EXPECTED_FAMILIES else "records.json families"

def die(msg): raise SystemExit(msg)
def read(va, n):
    # Node #115's executable .text mapping is VA 0x1000 above file offsets.
    b = TARGET.read_bytes()[va - 0x1000:va - 0x1000 + n]
    if len(b) != n: die("short ELF read")
    return b

def main():
    if hashlib.sha256(TARGET.read_bytes()).hexdigest() != SHA: die("target digest mismatch")
    rec = json.loads((PACKET/"records.json").read_text())
    if rec["sha256"] != SHA or len(rec["families"]) != 4: die("record mismatch")
    if families_mismatch(rec["families"]) is not None: die("records.json families differ")
    for f in rec["families"]:
        start, end = int(f["start"],16), int(f["end"],16)
        call, ret = int(f["call"],16), int(f["ret"],16)
        if end <= start or not (start <= call < end and start <= ret < end): die("boundary mismatch")
        for key in ("call_bytes", "terminal_bytes", "ret_bytes"):
            va = int(f["call" if key == "call_bytes" else "terminal" if key == "terminal_bytes" else "ret"],16)
            if read(va, len(bytes.fromhex(f[key]))).hex() != f[key]: die(f["id"]+" "+key+" mismatch")
    print(json.dumps({"target_sha256":SHA,"families_verified":4,"captured_code_executed_or_emulated":False}, indent=2))
if __name__ == "__main__": main()
