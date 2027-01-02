from elftools.elf.elffile import ELFFile
import hashlib,sys
from pathlib import Path

image = Path("artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(image).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
target = image[0x5be6360:0x5be6569]
objects = [ELFFile(p.open("rb")) for p in Path(sys.argv[1]).glob("obj/journal.journal.*.rcgu.o")]
(obj, section), = [(o, s) for o in objects for s in o.iter_sections()
                   if s.name.startswith(".text.") and "JournalInner" in s.name]
raw = section.data()
if not (len(raw) == len(target) == 521):
    raise AssertionError()
mask = set()
for r in obj.get_section_by_name(".rela"+section.name).iter_relocations():
    if not (r["r_info_type"] in (4, 9) and r["r_addend"] == -4):
        raise AssertionError()
    mask.update(range(r["r_offset"], r["r_offset"]+4))
diff = [hex(i) for i, b in enumerate(raw) if i not in mask and b != target[i]]
if not (len(mask) == 76 and len(diff) == 7):
    raise AssertionError()
print(hashlib.sha256(image).hexdigest(), "0x5be7360")
print("bytes 1.12.1", hashlib.sha256(raw).hexdigest(), "mismatch", diff)
print("target", target[0x40:0x50].hex())
print("control", raw[0x40:0x50].hex())
