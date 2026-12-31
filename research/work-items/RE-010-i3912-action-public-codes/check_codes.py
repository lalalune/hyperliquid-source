"""RE-010 #3912. Rebuild the public-code switch and check three #115 callers."""
import csv
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/"tools"))
import action_wire_signing_digest_115 as m
from byte_progress import compare

CODE, TABLE = 0x46f3210, 0x7de728
COPIES = (0x25f77a0, 0x46de430, 0x4e4c690)
RUST = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "--edition=2021",
        "-Copt-level=3", "-Coverflow-checks=yes"]


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return sha256(data).hexdigest()


def rust():
    # Use the existing source implementation. Do not read any target data in this step.
    text = (ROOT/"src/action-dispatch/src/reply.rs").read_text()
    numbers = text.split("const PUBLIC_CODES: [u16; ERROR_TAG_COUNT] = [")[1].split("];")[0]
    codes = [int(n) for n in numbers.split(",") if n.strip()]
    need(len(codes) == len(set(codes)) == 418, "code inventory")
    prior = HERE.with_name("RE-015-node115-action-error-describe")/"harness/errs/src/lib.rs"
    declaration = prior.read_text().split("static CODES:")[0]
    need(re.findall(r"V(\d+)", declaration) == list(map(str, range(418))), "enum order")
    arms = "".join(f"            Self::V{i} => {code},\n" for i, code in enumerate(codes))
    body = declaration+"""impl ErrorCode {
    #[inline(never)]
    pub fn code(&self) -> u32 {
        match self {
"""+arms+"""        }
    }
}
"""
    variants = ", ".join(f"ErrorCode::V{i}" for i in range(418))
    driver = """use codes::ErrorCode;
fn main() {
    for value in ["""+variants+"""] {
        println!("{}", value.code());
    }
}
"""
    return body, driver


def build(body, driver):
    with TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        (path/"codes.rs").write_text(body)
        (path/"test.rs").write_text(driver)
        subprocess.run(RUST+["--crate-type=rlib", "--emit=obj,link", "codes.rs"], cwd=path, check=True)
        subprocess.run(RUST+["--extern", "codes=libcodes.rlib", "test.rs"], cwd=path, check=True)
        result = subprocess.check_output([str(path/"test")], cwd=path)
        return (path/"codes.o").read_bytes(), list(map(int, result.splitlines()))


def extract(obj):
    elf = ELFFile(BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if s["st_info"]["type"] == "STT_FUNC"]
    text = elf.get_section(sym["st_shndx"])
    need("9ErrorCode4code" in sym.name and sym["st_value"] == 0 and
         sym["st_size"] == text.data_size == 14, "Rust function")
    rels = elf.get_section_by_name(".rela"+text.name)
    r, = rels.iter_relocations()
    ref = symbols.get_symbol(r["r_info_sym"])
    section = elf.get_section(ref["st_shndx"])
    need((r["r_offset"], r["r_info_type"], r["r_addend"]) == (6, 2, -4) and
         ref["st_value"] == 0 and section.name == ".rodata..Lswitch.table."+sym.name and
         section.data_size == 418*4, "PC32 switch table")
    field = dict(offset=6, kind=2, width=4, addend=-4, symbol=section.name, destination=TABLE)
    return text.data(), section.data(), field


def place(code, field):
    at = field["offset"]
    disp = field["destination"]+field["addend"]-CODE-at
    return code[:at]+struct.pack("<i", disp)+code[at+4:]


class Stop(Exception):
    pass


class Caller(m.Machine):
    def __init__(self, image):
        super().__init__(image)
        self.real = {CODE}
        for slot, va in [(0x64e5fa8, CODE), (0x64e0270, 0x1688a20), (0x64df6e8, 0x141e3a0)]:
            need(image.relative()[slot] == va, "indirect reference")
            self.memory.statics[slot] = va
        self.slots[0x141e3a0] = self.format_code

    def format_code(self, cpu):
        mem, args = self.memory, self.regs[m.RDX]
        need(self.regs[m.RSI] == 0x449bd4 and mem.read(args+8, 8) == 0x1688a20,
             "template and u32 formatter")
        need(mem.read(mem.read(args, 8), 4) == self.code and self.lookups == 1, "format argument")
        raise Stop

    def step(self, row):
        if row.va == CODE:
            need(self.regs[m.RDI] == m.ACT, "error pointer")
            self.lookups += 1
        if row.va-self.entry in (0x27, 0x9a, 0x120):
            need(row.va == self.entry+self.arm, "reply arm")
            if self.arm != 0x120:
                raise Stop
        return super().step(row)

    def check(self, entry, tag, code, kind):
        self.entry, self.code, self.lookups = entry, code, 0
        self.arm = {"masked": 0x120, "display": 0x27, "display_flagged": 0x9a}[kind]
        self.memory.write(m.ACT, 8, 0xfeedbeefa55a0000 | tag)
        try:
            self.run(entry, {m.RSI: m.ACT, m.RDI: m.OUT, m.RDX: tag & 1})
        except Stop:
            need(self.lookups == int(self.arm == 0x120), "lookup count")
        else:
            raise ValueError("missed reply branch")


def check():
    version = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    print(version.strip())
    body, driver = rust()
    obj, values = build(body, driver)
    need((obj, values) == build(body, driver), "repeat compiler output")
    code, data, field = extract(obj)
    image = m.load_image()
    print("Linux x86-64 #115", m.SHA256)
    need(image.exact_fde(CODE) == (CODE, CODE+14), "code FDE")
    target = image.blob[image.offset(CODE):image.offset(CODE)+14]
    original = image.blob[image.offset(TABLE):image.offset(TABLE)+len(data)]
    result = compare(code, target, [field])
    need(result["relocation_qualified"] and place(code, field) == target, "placed body")
    need(data == original and list(struct.unpack("<418I", data)) == values, "table values")
    prior = HERE.with_name("RE-010-node115-action-error-replies")/"classes.tsv"
    rows = list(csv.DictReader(prior.read_text().splitlines(), delimiter="\t"))
    need(len(rows) == 418 and sum(r["class"] == "masked" for r in rows) == 67, "reply inventory")
    direct, callers = m.Machine(image), Caller(image)
    template = b"\x17Unexpected error (code=\xc0\1)\0"
    need(direct.memory.bytes_at(0x449bd4, len(template)) == template, "template")
    for entry in COPIES:
        need(image.exact_fde(entry) == (entry, entry+586), "caller extent")
    for tag, (row, value) in enumerate(zip(rows, values, strict=True)):
        need(int(row["tag"]) == tag and int(row["public_code"]) == value, "dispatch source")
        direct.memory.write(m.ACT, 8, 0xffffffffffff0000 | tag)
        need(direct.run(CODE, {m.RDI: m.ACT}) == value, "direct lookup")
        for entry in COPIES:
            callers.check(entry, tag, value, row["class"])
    for j in set(range(14))-set(range(6, 10)):
        bad = bytearray(code)
        bad[j] ^= 1
        need(not compare(bad, target, [field])["relocation_qualified"], "opcode mutation")
    need(place(code, dict(field, destination=TABLE+4)) != target, "off-by-one table entry")
    # Swapping two Rust match arms generates the same instructions and wrong data.
    changed, wrong = build(body.replace("V0 => 0,", "V0 => 1,").replace("V1 => 1,", "V1 => 0,"), driver)
    alt, swapped, ref = extract(changed)
    need(alt == code and place(alt, ref) == target and swapped != data and
         [i for i in range(418) if values[i] != wrong[i]] == [0, 1], "incorrect labels")
    print("Two matching Rust builds, 418 direct returns, 1254 reply branches, 201 formatter arguments")
    print("10 opcode changes and one shifted table rejected, swapped arms agree in code but fail data")
    print(result["raw_equal_bytes"], "raw, 14 placed, 1672 switch bytes checked separately")
    report = dict(target_sha256=m.SHA256, compiler=version, source_sha256=sha(body.encode()),
                  driver_sha256=sha(driver.encode()), object_sha256=sha(obj), start=CODE, end=CODE+14,
                  target_hex=target.hex(), source_body_sha256=sha(code), target_body_sha256=sha(target),
                  table_hex=data.hex(), alternate_table_sha256=sha(swapped), relocations=[field],
                  comparison=result)
    return {"rebuilt.hex": code.hex()+"\n", "record.json": json.dumps(report, indent=2, sort_keys=True)+"\n"}


if __name__ == "__main__":
    for name, text in check().items():
        if sys.argv[1:] == ["--write"]:
            (HERE/name).write_text(text)
        need((HERE/name).read_text() == text, "stale "+name)
        print(name, sha(text.encode()))
