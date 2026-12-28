# SPDX-License-Identifier: MIT
"""RE-012 #3927 node #115. Static request builder comparison. No signing or execution."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

import capstone


MANIFEST_EXTERNAL = frozenset(set())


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
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE / "compiler.py"))
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as U
from unwind_compare_115 import require

SHARD = ROOT / "research/byte-windows/node-runtime-request-builder.json"
START, SIZE, SLOT = 0x38d9c60, 636, 0x64e6c60
CALLS = {
    0x294af20: [0x294b0a2],
    0x2ae41e0: [0x2ae4d64, 0x2ae51d0, 0x2ae579f],
    0x2cde430: [0x2cdee4f, 0x2cdf2b5, 0x2cdf899],
    0x2e098e0: [0x2e09c09, 0x2e0a08f],
    0x5a70c20: [0x5a70c9e], 0x5a70cc0: [0x5a70d3e], 0x5a70d60: [0x5a70e01],
}
DIRECT = {"8expiring17": 0x36c3000, "7destroy17": 0x38f74f0, "_Unwind_Resume": 0x63f0a50}
GOT = {"memcpy": (0x64df508, "memcpy"), "next_nonce": (0x64e0a68, 0x15064f0),
       "Utc3now17": (0x64e0990, 0x1629690), "opaque": (0x64e8ed0, 0x36c5350),
       "panic_in_cleanup": (0x64df4c0, 0x1680cab)}


def context(image):
    require(image.slots[SLOT] == hex(START) and image.fdes[START]["end"] == START+SIZE, "builder FDE")
    for start, sites in CALLS.items():
        for site in sites:
            op, disp = struct.unpack("<2si", image.body(site, 6))
            require(start <= site and site+6 <= image.fdes[start]["end"] and op == b"\xff\x15"
                    and site+6+disp == SLOT, "builder caller")
    for name, (slot, dest) in GOT.items():
        if name != "memcpy":
            require(image.slots[slot] == hex(dest) and dest in image.fdes, "GOT binding")
    require(DIRECT["8expiring17"] in image.fdes and DIRECT["7destroy17"] in image.fdes, "helper FDEs")
    resume = DIRECT["_Unwind_Resume"]
    op, disp = struct.unpack_from("<2si", image.data, image._offset(".plt", resume))
    require(op == b"\xff\x25", "resume PLT")
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    for name, section, slot, kind in (("_Unwind_Resume", ".rela.plt", resume+6+disp, 7),
                                       ("memcpy", ".rela.dyn", GOT["memcpy"][0], 6)):
        sec = image.secs[section]
        data = image.data[sec["offset"]:sec["offset"]+sec["size"]]
        info, = [i for a, i, add in struct.iter_unpack("<QQq", data) if a == slot and not add]
        require(info & 0xffffffff == kind and symbols[info >> 32][0] == name, "import")
    return resume+6+disp


def extract(obj):
    f, = [f for f in obj.functions() if "5Input6handle17" in f[0][0]]
    item = W["function"](obj, f)
    return dict(item, unwind=W["unwind"](obj.frame(f[1], f[2])))


def place(image, item):
    raw = bytes.fromhex(item["body"])
    require(len(raw) == SIZE and item["unwind"] == W["unwind"](image.frame(START)), "builder frame")
    target = image.body(START, SIZE)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    decoded = []
    for op in cs.disasm(target, START):
        if op.mnemonic == "call":
            if op.operands[0].type == capstone.CS_OP_IMM:
                decoded.append((op.address-START+op.imm_offset, 4, op.operands[0].imm))
            else:
                require("rip" in op.op_str, "indirect helper")
                decoded.append((op.address-START+op.disp_offset, 9, op.address+op.size+op.disp))
    require(op.address+op.size == START+SIZE and len(decoded) == 12, "complete decode")
    body, fields = bytearray(raw), []
    for field, binding in zip(item["fields"], decoded, strict=True):
        name, at, kind = (field[k] for k in ("symbol", "offset", "kind"))
        if kind == 4:
            dest, = [v for key, v in DIRECT.items() if key in name]
        else:
            dest, = [v[0] for key, v in GOT.items() if key in name]
        require((at, kind, dest) == binding and field["addend"] == -4 and raw[at:at+4] == bytes(4),
                "helper role or displacement")
        struct.pack_into("<i", body, at, dest-4-(START+at))
        fields.append(dict(field, address=dest))
    require(body == target, "request builder bytes")
    row = dict(start=hex(START), length=SIZE, sha256=sha256(body).hexdigest(), model=item["name"],
               raw=raw.hex(), fields=fields, unwind=item["unwind"],
               raw_differences=[n for n in range(SIZE) if target[n] != raw[n]],
               fixed_equal=SIZE-4*len(fields))
    return bytes(body), row


def compare():
    image = U.load_target()
    slot = context(image)
    with TemporaryDirectory() as temp:
        objects, ir = C["build"](Path(temp))
    plain, compiled = [extract(U.Object(data)) for data in objects]
    body, row = place(image, compiled)
    sources = [HERE / "model.rs", HERE / "compiler.py", C["GRAPH"] / "Cargo.lock",
               C["GRAPH"] / "Cargo.toml", C["GRAPH"] / "node/Cargo.toml"]
    return body, dict(target_sha256=U.SHA256, resume_slot=hex(slot),
                      callers={hex(k): list(map(hex, v)) for k, v in CALLS.items()},
                      cargo=C["CARGO"], rustc=C["RUSTC"], llc=C["LLC"], ir=ir, plain=plain,
                      sources={str(p.relative_to(ROOT)): sha256(p.read_bytes()).hexdigest() for p in sources},
                      records=[row])


def windows(record):
    row, = record["records"]
    return dict(schema_version=1, windows=[
        dict(id="node115-runtime-request-builder-38d9c60", component="node-runtime",
             target="node115", start=START, end=START+SIZE,
             label="Shared request builder and expiry policy (0x38d9c60)",
             source_kind="Rust 1.95.0 and LLVM IR aggregate scheduling, placed RELA fields",
             boundary_basis="Complete FDE, seven callers via GOT, exact normalized unwind and ordered bindings",
             target_body_sha256=row["sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
             source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                         offset=0, length=SIZE, body_sha256=row["sha256"]))])


if __name__ == "__main__":
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    code, result = compare()
    for path, value in ((HERE/"placed.bin", code), (HERE/"records.json", result), (SHARD, windows(result))):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", U.SHA256)
    row, = result["records"]
    print(hex(START), "plain", len(result["plain"]["body"])//2, "raw equal",
          SIZE-len(row["raw_differences"]), "fixed equal", row["fixed_equal"],
          "placed equal", SIZE, "unwind equal, 12 references, 12 calls from seven FDEs")
