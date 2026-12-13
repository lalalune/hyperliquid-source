"""Verify the node #115 probe descriptor and the corrected MultiGet extent."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY = "287e422a180db3ab26b3886265aa3bf5baecfba039e903efe8d855fcc25f7479"
HISTORICAL = "ab5849f6d9254f91e7ddb9b91a4775b434d5411f0bbd67398704add7c1633cba"
START, END = 0x5F0D740, 0x5F0E2C7
SITES = {
    0x5F0DA37: "488b98600c0000",
    0x5F0DA78: "89c2",
    0x5F0DA7A: "8b03",
    0x5F0DA7C: "4c8b4b08",
    0x5F0DA8E: "480fafc2",
    0x5F0DA96: "48c1e820",
    0x5F0DB4B: "448d5601",
    0x5F0DB4F: "4831f1",
    0x5F0DB52: "498b0cc9",
    0x5F0DB56: "443b5304",
    0x5F0DB5A: "72bc",
    0x5F0DB84: "31db",
}


def require(ok, what):
    if not ok:
        raise ValueError(what)


def section(data, name):
    table, = struct.unpack_from("<Q", data, 40)
    stride, count, strings = struct.unpack_from("<HHH", data, 58)
    rows = [struct.unpack_from("<IIQQQQIIQQ", data, table+i*stride) for i in range(count)]
    names = data[rows[strings][4]:rows[strings][4]+rows[strings][5]]
    row, = [r for r in rows if names[r[0]:].split(b"\0", 1)[0] == name]
    return row[3:6]


def check_fde(frame, address):
    size, cie, relative, extent = struct.unpack_from("<IIii", frame)
    require((size, 0x745964+4-cie) == (0x38, 0x730230), "FDE and CIE")
    start = address+8+relative
    require((start, start+extent) == (START, END), "FDE range")


def check_body(body):
    require(len(body) == END-START, "body extent")
    for va, word in SITES.items():
        index = va-START
        require(body[index:index+len(word)//2].hex() == word, hex(va))
    require(hashlib.sha256(body).hexdigest() == BODY, "full function SHA-256")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted a corrupt control")


def verify(path):
    data = path.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "node #115 SHA-256")
    packet = (HERE.parent / "RE-014-batch-lookup-115/records.json").read_bytes()
    require(hashlib.sha256(packet).hexdigest() == HISTORICAL, "historical records")
    old = json.loads(packet)["window"]
    require((int(old["start"], 16), int(old["end"], 16)) == (START, END), "historical endpoints")
    print("node #115", SHA)
    addr, offset, _ = section(data, b".eh_frame")
    fde = offset+0x745964
    frame = data[fde:fde+16]
    check_fde(frame, addr+0x745964)
    reject(check_fde, frame[:12]+struct.pack("<i", old["size_bytes"]), addr+0x745964)
    va, filepos, size = section(data, b".text")
    require(va <= START < END <= va+size, "executable section bounds")
    raw = data[filepos+START-va:filepos+END-va]
    check_body(raw)
    print(f"FDE +0x745964 [{START:#x},{END:#x}) {END-START} bytes", BODY)
    print("Historical size rejected", old["size_bytes"])
    for at in (0x5F0DA7A, 0x5F0DB56, 0x5F0DB5A, END-1):
        altered = bytearray(raw)
        altered[at-START] ^= 1
        reject(check_body, altered)
    reject(check_body, raw[:-1])
    print("Rejected four byte changes and a truncated body")
    cmd = ["objdump", "-d", "-w", "-M", "intel", f"--start-address={START}",
           f"--stop-address={END}", path]
    lines = subprocess.check_output(cmd, text=True).splitlines()
    code = bytearray()
    covered = set()
    for line in lines:
        fields = line.split("\t")
        if len(fields) < 3 or not re.fullmatch(r"\s*[0-9a-f]+:", fields[0]):
            continue
        pc = int(fields[0].strip()[:-1], 16)
        require(pc == START+len(code), "disassembly gap")
        code.extend(bytes.fromhex(fields[1]))
        if pc in SITES:
            require(fields[1].replace(" ", "") == SITES[pc], "instruction boundary")
            covered.add(pc)
            print(hex(pc), fields[1].strip(), fields[2].split(" <")[0].strip())
    require(code == raw and covered == SITES.keys(), "disassembly and binary agreement")
    result = subprocess.run([sys.executable, "-B", ROOT / "tests/test_batch_lookup_115.py"],
                            text=True, capture_output=True)
    for line in result.stdout.splitlines():
        if any(token in line for token in ("dword", "rounds", "FDE extent", "FAIL")):
            print(line)
    require(result.returncode == 0 and "ALL TESTS PASSED" in result.stdout,
            result.stderr or result.stdout)
    print("batch lookup checks passed", result.stdout.count("PASS:"))
    print("VERIFIED")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, default=ROOT / "artifacts/node/115/hl-node")
    verify(parser.parse_args().image)
