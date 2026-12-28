"""Verify full data tables in the pinned node #115 ELF against released native-library sources."""
from hashlib import sha256
from pathlib import Path
import json
import re
import struct
import sys
import tarfile

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CACHE = Path(sys.argv[1])
TARGET = Path("artifacts/node/115/hl-node")
sys.path.insert(0, str(Path.cwd() / "tools"))
from elf_index import sections

data = TARGET.read_bytes()
assert sha256(data).hexdigest() == TARGET_SHA
layout = {section["name"]: section for section in sections(data)}


def read(section, address, size):
    row = layout[section]
    delta = address - row["address"]
    assert 0 <= delta <= row["size"] - size
    start = row["offset"] + delta
    return data[start:start + size]


def from_archive(name, digest, files):
    path = CACHE / f"{name}.crate"
    assert sha256(path.read_bytes()).hexdigest() == digest
    print(name, digest)
    with tarfile.open(path) as archive:
        return [archive.extractfile(f"{name}/{part}").read().decode() for part in files]


def rip_target(address, prefix):
    instruction = read(".text", address, len(prefix) + 4)
    assert instruction.startswith(prefix)
    return address + len(instruction) + struct.unpack_from("<i", instruction, len(prefix))[0]


print("node #115", TARGET_SHA)



def compare_catalogued(address, expected_end):
    catalog = json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))
    entry, = [item for item in catalog["windows"] if item["start"] == address]
    assert entry["end"] == expected_end
    source = entry["source"]
    original = Path(source["path"]).read_bytes()[source["offset"]:source["offset"] + expected_end - address]
    actual = read(".text", address, expected_end - address)
    assert sha256(original).hexdigest() == source["body_sha256"]
    assert sha256(actual).hexdigest() == entry["target_body_sha256"]
    fields = json.loads(Path(entry["relocations"]["path"]).read_text(encoding="utf-8"))
    for item in entry["relocations"]["pointer"]:
        fields = fields[item]
    masked = {i for row in fields for i in range(row["offset"], row["offset"] + row["width"])}
    verified = [i for i, (a, b) in enumerate(zip(original, actual)) if i not in masked and a == b]
    assert len(verified) == len(actual) - len(masked)
    print("catalogued and target bytes", len(verified), "/", len(actual))
    return {address + row["offset"]: row for row in fields}

def selected(fields, ip, prefix, target):
    field = ip + len(prefix)
    assert fields[field]["width"] == 4
    assert rip_target(ip, prefix) == target
    print("linked reference", hex(ip), "->", hex(target))


import subprocess
source, = from_archive("sysinfo-0.29.11", "cd727fc423c2060f6c92d9534cef765c65a6ed3f428a03d7def74a8c4348e666", ["src/network_helper_nix.rs"])
body = re.search(r"fn get_interface_address\(\)(.*?)^\}", source, re.S | re.M)[1]
assert "retry_eintr!(libc::getifaddrs(&mut ifap))" in body
assert "!ifap.is_null()" in body
fields = compare_catalogued(0x5ccd2e0, 0x5ccd3c4)
for ip, target in ((0x5ccd2fd, 0x64ecb38), (0x5ccd307, 0x64dffc8)):
    selected(fields, ip, b"\xff\x15", target)
out = subprocess.check_output([Path(sys.argv[2]) / "readelf", "-rW", TARGET], text=True)
for address, symbol in ((0x64ecb38, "getifaddrs@GLIBC_2.3"), (0x64dffc8, "__errno_location@GLIBC_2.2.5")):
    assert re.search(r"^0*" + format(address, "x") + r"\s+\S+\s+R_X86_64_GLOB_DAT\s+\S+\s+" + re.escape(symbol) + r"\s+\+ 0$", out, re.M)
    print("dynamic import", hex(address), symbol)
