"""Extract the five address-taken Bytes callbacks from independent Rust objects."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import argparse
import json

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PROFILES = ("o2", "o3", "os")
CALLBACKS = ("11owned_clone", "12owned_to_vec", "12owned_to_mut", "15owned_is_unique", "10owned_drop")
CLONE = "488b06f048ff007e1a4889570848894f1048894718488d05000000004889074889f8c350ff1500000000"
COPY = "488b06488b5608488b00488b4e104883c618ffe0"
RELEASE = {
    "o2": "4883ec280f10070f104f100f2904240f294c2410488d7c2418488b0424488b742408488b542410ff50204883c428c3",
    "os": "488b07488b7708488b4020488b57104883c718ffe0",
}
RELEASE["o3"] = RELEASE["o2"]


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def inspect(raw, profile):
    elf = ELFFile(BytesIO(raw))
    check(elf.header["e_machine"] == "EM_X86_64" and elf.header["e_type"] == "ET_REL"
          and elf.elfclass == 64 and elf.little_endian, "object platform")
    symtab = elf.get_section_by_name(".symtab")
    secs = list(elf.iter_sections())
    rel = {s["sh_info"]: list(s.iter_relocations()) for s in secs if s["sh_type"] == "SHT_RELA"}

    def target(r):
        sym = symtab.get_symbol(r["r_info_sym"])
        check(sym["st_value"] == 0, "section reference")
        return sym["st_shndx"]

    rows = []
    for idx, slots in rel.items():
        if not secs[idx].name.startswith(".data.rel.ro.") or secs[idx]["sh_size"] != 40:
            continue
        if not any(isinstance(target(r), int) and "11owned_clone" in secs[target(r)].name for r in slots):
            continue
        check(secs[idx].data() == bytes(40), "relocation contents")
        check([(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in slots]
              == [(8 * i, 1, 0) for i in range(5)], "callback order")
        methods = [target(r) for r in slots]
        names = [secs[s].name for s in methods]
        check(all(n.startswith(".text._ZN5bytes5bytes" + label + "17h")
                  for label, n in zip(CALLBACKS, names, strict=True)), "typed slots")
        check(secs[methods[0]].data().hex() == CLONE and secs[methods[3]].data().hex() == "31c0c3",
              "owned clone and constant false result")
        # The first displacement refers back to this table. The other is a cold abort call.
        lea, abort = rel[methods[0]]
        check((lea["r_offset"], lea["r_info_type"], lea["r_addend"], target(lea)) == (24, 2, -4, idx)
              and (abort["r_offset"], abort["r_info_type"], abort["r_addend"]) == (38, 9, -4)
              and "5bytes5abort17h" in symtab.get_symbol(abort["r_info_sym"]).name, "owned backlink")
        rows.append(dict(table=secs[idx].name, names=names, sizes=[secs[i]["sh_size"] for i in methods],
                         sha256=[sha256(secs[i].data()).hexdigest() for i in methods]))
    check(len(rows) == 4 and [len({r["names"][i] for r in rows}) for i in range(5)] == [4, 4, 4, 1, 4],
          "four owner variations")
    for method, expected in (("10copy_slice", COPY), ("7release", RELEASE[profile])):
        matches = [s.data().hex() for s in secs if s.name.startswith(".text.") and method + "17h" in s.name]
        check(matches == [expected], "caller ABI " + method)
    return dict(object_sha256=sha256(raw).hexdigest(), clone=CLONE, copy_slice=COPY,
                release=RELEASE[profile], slots=rows)


def controls(raw, profile):
    elf = ELFFile(BytesIO(raw))
    secs = list(elf.iter_sections())
    symtab = elf.get_section_by_name(".symtab")
    def position(label):
        return next(s["sh_offset"] for s in secs if s.name.startswith(".text.") and label + "17h" in s.name)
    first = next(s for s in secs if s["sh_type"] == "SHT_RELA" and secs[s["sh_info"]]["sh_size"] == 40
                 and any(isinstance(j := symtab.get_symbol(r["r_info_sym"])["st_shndx"], int)
                         and "11owned_clone" in secs[j].name for r in s.iter_relocations()))
    denied = []
    for desc, pos in (("addressed slot", first["sh_offset"] + 24), ("method relocation", first["sh_offset"] + 8),
                      ("reference count", position("11owned_clone") + 3),
                      ("length store", position("11owned_clone") + 15),
                      ("is_unique return", position("15owned_is_unique")),
                      ("caller length", position("10copy_slice") + 13),
                      ("release", position("7release"))):
        buf = bytearray(raw)
        buf[pos] ^= 1
        try:
            inspect(buf, profile)
        except ValueError:
            denied.append(desc)
        else:
            raise ValueError("accepted " + desc)
    return denied


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("root", type=Path, help="directory containing o2/owners.o, o3/owners.o and os/owners.o")
    parser.add_argument("--export", type=Path)
    args = parser.parse_args()
    result = {}
    for tag in PROFILES:
        raw = (args.root / tag / "owners.o").read_bytes()
        result[tag] = inspect(raw, tag)
        result[tag]["rejected"] = controls(raw, tag)
        print(tag, result[tag]["object_sha256"], "4 sets and 7 object controls")
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    if args.export:
        args.export.write_bytes(data)
    else:
        check((HERE / "compiler.json").read_bytes() == data, "compiler comparison")
    print("PASS compiler", sha256(data).hexdigest())


if __name__ == "__main__":
    main()
