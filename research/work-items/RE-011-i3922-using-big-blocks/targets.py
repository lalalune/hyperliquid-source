"""Check linked destinations of the address reader against separate helper builds."""
import io
import json
import struct
from pathlib import Path

from elftools.elf.elffile import ELFFile
from verify import A, DECODER, RECORDS, readers, require, digest
import byte_progress
import vaults_registry_i3925 as registry


def imported(image, plt):
    code = image.read(plt, 6, ".plt")
    require(code[:2] == b"\xff\x25", "indirect PLT branch")
    slot = plt + 6 + struct.unpack_from("<i", code, 2)[0]
    elf = ELFFile(io.BytesIO(image.data))
    entry, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
              if r["r_offset"] == slot and r["r_info_type"] == 7]
    symbol = elf.get_section_by_name(".dynsym").get_symbol(entry["r_info_sym"])
    require(symbol.name == "_Unwind_Resume" and symbol["st_shndx"] == "SHN_UNDEF", "PLT import")
    print(hex(plt), hex(slot), symbol.name, "JUMP_SLOT")


def check():
    image = readers.Image()
    readers.EARLIER.clear()
    data = json.loads(RECORDS.read_bytes())
    model = data["models"][data["records"][0]["model"]]
    code = image.read(A, image.fdes[A]-A, ".text")
    edges = readers.match(model, code, A, image)
    roles = {}
    for row in data["calls"]:
        dest, = row["targets"]
        roles[row["role"]] = dest
    require(set(edges) == set(roles.items()) and len(set(roles.values())) == 22, "bindings")
    print(readers.SHA, hex(A), len(edges), "edges", len(roles), "destinations")
    imported(image, roles.pop("_Unwind_Resume"))
    require(DECODER in roles.values(), "FixedBytes")
    entries = registry.load()
    count = 0
    for role, dest in sorted(roles.items(), key=lambda x: x[1]):
        if dest == DECODER:
            print(hex(dest), "open", role)
            continue
        window, = [w for w in entries["windows"] if w["start"] == dest and w["target"] == "node115"]
        def evidence(path):
            buf = Path(path).read_bytes()
            require(digest(buf) == entries["evidence_sha256"][path], path)
            return buf
        source = window["source"]
        buf = evidence(source["path"])
        if source["encoding"] == "hex":
            buf = bytes.fromhex(buf.decode("ascii"))
        start = source.get("offset", 0)
        require(image.fdes[dest] == window["end"], "helper FDE")
        size = window["end"] - dest
        body = buf[start:start+size]
        target = image.read(dest, size, ".text")
        require(digest(body) == source["body_sha256"] and digest(target) == window["target_body_sha256"],
                "destination hash")
        fields = []
        if ref := window.get("relocations"):
            fields = json.loads(evidence(ref["path"]))
            for key in ref["pointer"]:
                fields = fields[key]
        result = byte_progress.compare(body, target, fields)
        require(result["relocation_qualified"], "helper comparison")
        flip = bytes([target[0] ^ 1]) + target[1:]
        require(not byte_progress.compare(body, flip, fields)["relocation_qualified"], "helper opcode")
        print(hex(dest), size, result["raw_equal_bytes"], result["relocation_bytes"],
              image.fdes.get(dest) == window["end"], window["id"], role)
        count += 1
    require(count == 20, "helper set")


if __name__ == "__main__":
    check()
