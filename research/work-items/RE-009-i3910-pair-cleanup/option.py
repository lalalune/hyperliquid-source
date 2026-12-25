"""Follow a saved scan-pair probe's 429-byte rejection into the 34-byte option destructor."""
import json
from pathlib import Path
import sys
from extract import reader, require, sha
from verify_edges import get

if __name__ == "__main__":
    folder = Path(sys.argv[1])
    packet = json.loads((folder/"evidence/links.json").read_bytes())["251"]
    elf = reader.base.Link(folder/"251/probe")
    dst = get(packet["links"][1], 0x2b)
    image = sha(elf.elf.data)
    require(image == packet["links"][1]["image_sha256"], "source image")
    start = int(dst["to"], 16)
    require(elf.read(start, 429).hex() == dst["rejected_code"], "block body")
    option, imp = elf.destination(start, 0x195, 4, 0)
    require(imp is None and elf.elf.fdes[option]["end"]-option == 34, "option extent")
    code = elf.read(option, 34)
    free, imp = elf.destination(option, 0x1d, 9, 0)
    print(json.dumps(dict(image=image, start=hex(start), option=hex(option), code=code.hex(),
                          name=elf.elf.names[option], free=imp or elf.elf.names[free]), indent=2))
