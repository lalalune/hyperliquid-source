"""Retain both extent differences and check every inner table relocation."""
from pathlib import Path
import hashlib
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as model
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def extract(image, data):
    secs = sections(data)
    by_name = {s["name"]: i for i, s in enumerate(secs)}

    def section(name):
        s = secs[by_name[name]]
        return data[s["offset"]:s["offset"] + s["size"]]

    def relocs(name):
        sym = section(".symtab")
        for offset, info, addend in struct.iter_unpack("<QQq", section(".rela" + name)):
            idx = (info >> 32)*24
            shndx, value = struct.unpack_from("<HQ", sym, idx+6)
            yield dict(offset=offset, kind=info & 0xffffffff, addend=addend,
                       section=secs[shndx]["name"], symbol_value=value)

    bodies, records = b"", []
    for slot, va, fn in [(0x64e4f20, 0x36c5a80, "6weight"), (0x64e8f98, 0x3d38680, "5multi"),
                         (0x64e8fa0, 0x37bdec0, "3hip")]:
        require(image.relative()[slot] == va, "weight target")
        _, end = image.exact_fde(va)
        target = image.blob[image.offset(va):image.offset(end-1)+1]
        name, = [n for n in by_name if n.startswith(".text._ZN4wire"+fn+"17h")]
        body = section(name)
        fields = list(relocs(name))
        record = dict(start=va, end=end, slot=slot, symbol=name[6:], source_offset=len(bodies),
                      source_size=len(body), target_body_sha256=sha(target), target_hex=target.hex(),
                      source_body_sha256=sha(body), relocations=fields)
        if va == 0x37bdec0:
            table_name = name.replace(".text.", ".rodata.")
            require(fields == [dict(offset=0x73, kind=2, addend=-4, section=table_name, symbol_value=0)],
                    "inner dispatcher relocation")
            diffs = [i for i in range(len(body)) if target[i] != body[i]]
            require(len(body) == len(target) == 160 and diffs == list(range(0x73, 0x77)), "hip body")
            base = va+0x77+struct.unpack_from("<i", target, 0x73)[0]
            require(base == 0x79c3d4, "inner table")
            entries = list(relocs(table_name))
            require(len(entries) == 7 and len(section(table_name)) == 28, "table size")
            start = image.offset(base)
            raw = image.blob[start:start+28]
            for i, (displacement, entry) in enumerate(zip(struct.unpack("<7i", raw), entries)):
                # PC32 uses the address of its own entry as P. The code adds
                # the table base, so the compiler includes 4*i in the addend.
                dest = base + displacement - va
                require(0 <= dest < 160 and entry == dict(offset=4*i, kind=2, addend=dest+4*i,
                                                         section=name, symbol_value=0), "inner destination")
            record.update(differences=diffs, target_table_hex=raw.hex(), table_relocations=entries)
        else:
            require(len(body) != len(target), "reassess changed candidate")
            record["comparison_mode"] = "extent-mismatch"
        records.append(record)
        bodies += body
    return {"weights.hex": bodies.hex()+"\n",
            "weights.json": json.dumps(dict(target_sha256=TARGET, records=records), indent=2, sort_keys=True)+"\n"}


def main():
    image = model.load_image(expected=TARGET)
    print("RE-010-node115-action-delay-bindings", TARGET)
    for attempt in range(2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as name:
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-name", "wire", "--crate-type",
                            "lib", "-C", "opt-level=3", "-C", "overflow-checks=yes", "--emit=obj",
                            str(HERE / "weight.rs")], cwd=name, check=True)
            files = extract(image, (Path(name)/"wire.o").read_bytes())
        for file, text in files.items():
            if attempt == 0 and sys.argv[1:] == ["--write"]:
                (HERE / file).write_text(text)
            require((HERE / file).read_text() == text, file)
            print(attempt+1, file, sha(text.encode()))
    for r in json.loads(files["weights.json"])["records"]:
        print(hex(r["start"]), r["source_size"], r["end"] - r["start"],
              r.get("comparison_mode", "PC32 only, 7/7 destinations"))


if __name__ == "__main__":
    main()
