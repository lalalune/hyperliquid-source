"""Check complete #115 body bytes, each code relocation and both 92-entry tables."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from probes import ROOT, HERE, TARGET, require, model
from elf_index import sections

RUST = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-Copt-level=3",
        "-Coverflow-checks=yes"]
ACTIVE = ROOT / "src/action-wire/src"
CALLS = {0x69: ("6single", 0x64e8e10, 0x3d29510),
         0x8d: ("5batch", 0x64e8e18, 0x41d5c40),
         0xb7: ("5order", 0x64e8e20, 0x37b9ba0)}


def build(tmp):
    # Import the active record and time calculations without building unrelated consumers.
    rows = (ACTIVE / "delay.rs").read_text().split("/// Payloads read")[0]
    (tmp / "ext.rs").write_text(f'''#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path="{ACTIVE}/variants.rs"] mod variants;
mod delay {{
{rows[rows.index("#[repr(C"):]}
#[path="{ACTIVE}/delay/seconds.rs"] mod seconds;
pub use seconds::*;
}}
#[path="{HERE}/helpers.rs"] mod helpers;
pub use helpers::*;
''')
    subprocess.run(RUST + ["ext.rs"], cwd=tmp, check=True)
    subprocess.run(RUST + ["--emit=obj", "--extern", "ext=libext.rlib", "--crate-name", "sec",
                           str(HERE / "dispatch.rs")], cwd=tmp, check=True)
    return (tmp / "sec.o").read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compare(source, target, offsets):
    require(len(target) == len(source), "body size")
    mask = {o+i for o in offsets for i in range(4)}
    different = [i for i, (s, t) in enumerate(zip(source, target)) if s != t]
    require(set(different) <= mask, f"non-relocation differences {set(different) - mask}")
    return different


def inspect(image, obj):
    secs = sections(obj)
    by_name = {s["name"]: s for s in secs}

    def section(name):
        rec = by_name[name]
        return obj[rec["offset"]:rec["offset"] + rec["size"]]

    def relocations(name):
        sym, strings = section(".symtab"), section(".strtab")
        for off, info, addend in struct.iter_unpack("<QQq", section(".rela"+name)):
            start, _, _, idx, value, _ = struct.unpack_from("<IBBHQQ", sym, (info >> 32)*24)
            symbol = strings[start:].split(b"\0", 1)[0].decode()
            yield dict(offset=off, kind=info & 0xffffffff, addend=addend, symbol=symbol,
                       section=secs[idx]["name"], value=value)

    rebuilt, records = b"", []
    for va, fragment, pc, base, calls in [(0x36c5b00, "9is_cancel", 0x18, 0x79b850, {}),
                                         (0x36c3030, "7seconds", 0x17, 0x79ae40, CALLS)]:
        _, end = image.exact_fde(va)
        begin = image.offset(va)
        target = image.blob[begin:begin + end-va]
        text, = [n for n in by_name if n.startswith(".text._ZN3sec"+fragment+"17h")]
        table = text.replace(".text.", ".rodata.")
        body = section(text)
        rel = list(relocations(text))
        require([r["offset"] for r in rel] == [pc, *calls], "code relocations")
        for r in rel:
            off = r["offset"]
            require(r["addend"] == -4 and r["value"] == 0 and body[off:off+4] == bytes(4), "addend")
            dest = va+off+4+struct.unpack_from("<i", target, off)[0]
            if off == pc:
                require(r["kind"] == 2 and r["section"] == table and dest == base, "table PC32")
            else:
                callee, slot, address = calls[off]
                require(r["kind"] == 9 and r["section"] == "" and
                        r["symbol"].startswith("_ZN3ext7helpers"+callee+"17h"), "helper GOTPCREL")
                require(dest == slot and image.relative()[slot] == address, "resolved helper")
                r.update(slot=slot, callee=address)
        diff = compare(body, target, [pc, *calls])
        mutant = bytearray(body)
        mutant[0] ^= 1
        try:
            compare(mutant, target, [pc, *calls])
        except ValueError:
            pass
        else:
            raise ValueError("opcode mutation accepted")
        pos = image.offset(base)
        raw = image.blob[pos:pos+92*4]
        entries = list(relocations(table))
        require(section(table) == bytes(92*4) and len(entries) == 92, "table length")
        for i, (r, delta) in enumerate(zip(entries, struct.unpack("<92i", raw))):
            expected = base + delta - va
            require(0 <= expected < end-va and r["kind"] == 2 and r["section"] == text
                    and r["value"] == 0 and r["offset"] == i*4 and
                    r["addend"] - 4*i == expected, f"table destination {i}")
        records.append(dict(start=va, end=end, symbol=text[6:], target_hex=target.hex(),
                            target_body_sha256=sha(target), source_offset=len(rebuilt),
                            source_body_sha256=sha(body), relocations=rel, differences=diff,
                            table_va=base, target_table_hex=raw.hex(), table_relocations=entries))
        rebuilt += body
    return {"records.json": json.dumps(dict(target_sha256=TARGET, records=records), indent=2)+"\n",
            "rebuilt.hex": rebuilt.hex()+"\n"}


def main():
    image = model.load_image(expected=TARGET)
    print(HERE.name, TARGET)
    for attempt in (1, 2):
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            files = inspect(image, build(Path(tmp)))
        for name, text in files.items():
            if attempt == 1 and sys.argv[1:] == ["--write"]:
                (HERE / name).write_text(text)
            require((HERE / name).read_text() == text, name)
            print(attempt, name, sha(text.encode()))
    for r in json.loads(files["records.json"])["records"]:
        print(hex(r["start"]), r["end"] - r["start"], "bytes, raw differences", r["differences"])
    print("PASS 184 linked destinations, two PC32, three GOTPCREL and two opcode controls")


if __name__ == "__main__":
    main()
