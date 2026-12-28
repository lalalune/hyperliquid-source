# SPDX-License-Identifier: MIT
"""Static node #115 placement of the outcome metadata cache constructor."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

BASE = HERE.parent
ROOT = BASE.parents[1]
PROBE = BASE / "RE-012-i3927-compiled-25034f0-115"
WAVE = BASE / "RE-012-i3927-node-runtime-dec24-wave19"
DROPS = BASE / "RE-007-node115-container-drops"
W = runpy.run_path(str(BASE / "RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as uc
from unwind_compare_115 import require

START, SIZE = 0x25034F0, 1347
SLOW, SLOT = 0x2EE4040, 0x64E5F88


def digest(data):
    return sha256(data).hexdigest()


def compile_probe(folder):
    out = folder / "objects"
    env = dict(os.environ, RUSTUP_TOOLCHAIN="1.95.0")
    subprocess.run(["bash", PROBE/"build.sh", ROOT, out], check=True, env=env)
    report = subprocess.check_output([sys.executable, "-B", PROBE/"compare.py", ROOT, out], text=True)
    for line in report.splitlines():
        if " mask 116 " in line or line.startswith("rejected"):
            print(line)
    objects = [uc.Object(p.read_bytes()) for p in (out/"8").glob("*.o")]
    (obj, func), = [(o, f) for o in objects for f in o.functions()
                    if "ProfiledRwLock" in f[0][0] and "3new17h" in f[0][0]]
    record = W["function"](obj, func)
    record["unwind"] = W["unwind"](obj.frame(func[1], func[2]))
    return record


def rel32(code, pos, base):
    return base + pos + 4 + struct.unpack_from("<i", code, pos)[0]


def read_data(image, section, va, length):
    pos = image._offset(section, va)
    image._offset(section, va + length - 1)
    return image.data[pos:pos+length]


def callers(image):
    result = []
    for parent, call, label, disp in [(0x2AEAEF0, 0x2AEDBF1, 0x604EFB, 0x3E0),
                                      (0x2CB6500, 0x2CB91DB, 0x60C2BA, 0x730)]:
        pos = call - 35
        require(parent <= pos and call + 5 <= image.fdes[parent]["end"], "caller extent")
        code = image.body(pos, 40)
        require(code[:3] == b"\x48\x8d\x15" and rel32(code, 3, pos) == label
                and code[7:10] == b"\x4c\x8d\x05"
                and code[14:22] == bytes.fromhex("488dbc24") + struct.pack("<I", disp)
                and code[22:36] == bytes.fromhex("b91f0000004889c6488b5c2410e8")
                and rel32(code, 36, pos) == START, "constructor arguments")
        name = read_data(image, ".rodata", label, 31)
        require(name == b"info_handler_outcome_meta_cache", "cache name")
        result.append(dict(parent=parent, call=call, label=label, name=name.decode(),
                           output_rsp_offset=disp, instructions=code.hex()))
    return result


def check_slow(image):
    doc = json.loads((DROPS/"records.json").read_bytes())
    row, = [x for x in doc["records"] if x["start"] == SLOW]
    require(doc["target_sha256"] == uc.SHA256 and image.slots[SLOT] == hex(SLOW)
            and image.fdes[SLOW]["end"] == row["end"] == SLOW + 473, "Arc slot or extent")
    off = row["source_offset"]
    code = bytearray((DROPS/"bodies.bin").read_bytes()[off:off+473])
    require(digest(code) == row["source_body_sha256"], "RE-007 body")
    for field, ref in zip(row["relocations"], row["resolution"], strict=True):
        i = field["offset"]
        require(i == ref["offset"] and field["width"] == 4 and field["addend"] == -4, "Arc operand")
        struct.pack_into("<i", code, i, ref["field_target"] - SLOW - i - 4)
    require(code == image.body(SLOW, 473), "RE-007 placement")
    return digest(code)


def normalize(name):
    name = re.sub(r"17h[0-9a-f]{16}E(\.llvm\.\d+)?$", "E", name.removeprefix(".text."))
    return re.sub(r"^anon\.[0-9a-f]{32}\.(\d+)\.llvm\.\d+$", r"anon.\1", name)


def place(image, record):
    doc = json.loads((WAVE/"records.json").read_bytes())
    sibling, = [r for r in doc["records"] if r["start"] == 0x2504AF0]
    base = sibling["start"]
    body = image.body(base, sibling["end"] - base)
    require(doc["target_sha256"] == uc.SHA256 and digest(body) == sibling["target_body_sha256"],
            "sibling body")
    code = bytearray.fromhex(record["body"])
    require(len(code) == SIZE and len(record["fields"]) == 29, "object extent")
    fields, forward, reverse = [], {}, {}
    end = 0
    for field, site, rela in zip(record["fields"], sibling["sites"], sibling["relocations"], strict=True):
        i, kind, name = field["offset"], field["kind"], field["symbol"]
        require(end <= i <= SIZE-4 and code[i:i+4] == bytes(4) and field["addend"] == -4, "field")
        end = i + 4
        if i == 0x511:
            require(kind == 9 and normalize(name) == "_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slowE",
                    "Arc cleanup")
            address, dest = SLOT, SLOW
        else:
            require(normalize(name) == site["symbol"].split("#")[0] and kind == rela["kind"]
                    and site["offset"] == rela["offset"], "sibling operand")
            address = rel32(body, site["offset"], base)
            dest = int(site["destination"], 16)
        if name == "memcpy":
            require(kind == 9 and address == dest == 0x64DF508, "memcpy slot")
        else:
            resolved = int(image.slots[address], 16) if kind == 9 else address
            require(resolved == dest, "destination")
        require(forward.setdefault(name, dest) == dest and reverse.setdefault(dest, name) == name,
                "ambiguous binding")
        struct.pack_into("<i", code, i, address + field["addend"] - START - i)
        fields.append(dict(field, address=address, destination=dest))
    return bytes(code), fields


def compare(image, record):
    require(image.fdes[START]["end"] == START + SIZE, "FDE")
    require(W["unwind"](image.frame(START)) == record["unwind"], "unwind")
    dyn = image.secs[".rela.dyn"]
    entries = struct.iter_unpack("<QQq", read_data(image, ".rela.dyn", dyn["address"], dyn["size"]))
    require([(info, add) for va, info, add in entries if va == 0x64DF508] == [((7 << 32) | 6, 0)]
            and list(image._symtab(".dynsym", ".dynstr"))[7][0] == "memcpy", "GLOB_DAT")
    slow_hash = check_slow(image)
    path = read_data(image, ".rodata", int(image.slots[0x64304C0], 16), 90)
    require(path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/map.rs"
            and struct.unpack("<QII", read_data(image, ".data.rel.ro", 0x64304C8, 16)) == (90, 306, 46),
            "panic location")
    code, fields = place(image, record)
    require([f["address"] for f in fields if f["kind"] == 2] == [0x64304C0]*2, "Location operands")
    target = image.body(START, SIZE)
    require(code == target, "placed bytes")
    raw = bytes.fromhex(record["body"])
    equal = sum(a == b for a, b in zip(raw, target, strict=True))
    require(equal == SIZE - 4*len(fields), "unplaced comparison")
    return code, dict(target_sha256=uc.SHA256, start=START, end=START+SIZE, fde=image.fdes[START],
                      callers=callers(image), fields=fields, source_sha256=digest(raw),
                      raw_equal_bytes=equal, placed_sha256=digest(code), slow_sha256=slow_hash)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    print("Linux x86-64 #115", uc.SHA256)
    if args.rebuild or args.write:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
            record = compile_probe(Path(tmp))
    else:
        record = json.loads((HERE/"compiler.json").read_bytes())
    code, result = compare(image, record)
    for name, data in [("compiler.json", record), ("records.json", result), ("placed.bin", code)]:
        content = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    print("0x25034f0 callers", [hex(r["call"]) for r in result["callers"]], "unwind equal", uc.FIELDS)
    print("1231 fixed + 29 rel32 fields = 1347 bytes equal", result["placed_sha256"])
    print("RE-007 0x2ee4040 473 bytes equal after placement", result["slow_sha256"])


if __name__ == "__main__":
    main()
