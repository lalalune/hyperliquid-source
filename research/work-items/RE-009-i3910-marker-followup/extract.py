"""Extract caller metadata directly from a new symbolized Linux probe. No reference image."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, str(Path("tools").resolve()))
from unwind_compare_115 import Image, require  # noqa: E402


def extract(path):
    link = Image(path.read_bytes())
    rela = link.secs[".rela.dyn"]
    addr = {slot: value for slot, info, value in struct.iter_unpack(
        "<QQq", link.data[rela["offset"]:rela["offset"] + rela["size"]]) if info == 8}
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    output = {}
    for name in ("checkpoint_shard", "write_marker"):
        stem = "_ZN16checkpoint_probe6db_hub" + str(len(name)) + name + "17h"
        start, = [pc for symbol, pc in link.symbols.items() if symbol.startswith(stem)]
        body = link.body(start, link.fdes[start]["end"] - start)
        fields = []
        for ins in decoder.disasm(body, start):
            if ins.mnemonic != "lea" or "rip" not in ins.op_str or ins.disp_size != 4:
                continue
            slot = ins.address + ins.size + ins.disp
            if slot not in addr or not in_section(link, ".rodata", addr[slot]):
                continue
            base = link._offset(".data.rel.ro", slot)
            length, line, column = struct.unpack_from("<QII", link.data, base + 8)
            offset = link._offset(".rodata", addr[slot])
            text = link.data[offset:offset + length] if length < 400 else b""
            if text in (b"base/src/fu.rs", b"db/src/db_hub.rs"):
                fields.append(dict(offset=ins.address - start + ins.disp_offset,
                                   location=[text.decode(), line, column], address=hex(slot),
                                   lea=ins.bytes.hex()))
        output[name] = dict(address=hex(start), size=len(body), fields=fields)
    return dict(image_sha256=sha256(link.data).hexdigest(), callers=output)


def in_section(elf, name, address):
    row = elf.secs[name]
    return 0 <= address - row["address"] < row["size"]


if __name__ == "__main__":
    print(json.dumps(extract(Path(sys.argv[1])), indent=2))
