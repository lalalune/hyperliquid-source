"""Rebuild opcodes.tsv from the published revm 41.0.0 archives: make_opcodes.py DIR_WITH_CRATE_FILES [--write]"""
import hashlib, io, re, sys, tarfile
from pathlib import Path

PACKET = Path(__file__).resolve().parent
LOCKED = PACKET.parent / "RE-011-node115-revm-version-locations/crates.sha256"


def member(folder, crate, path):
    name = crate + "-41.0.0.crate"
    want = [l.split()[0] for l in LOCKED.read_text().splitlines() if l.split()[-1] == name]
    data = (Path(folder) / name).read_bytes()
    if want != [hashlib.sha256(data).hexdigest()]:
        raise ValueError("archive does not match its committed checksum: " + name)
    with tarfile.open(fileobj=io.BytesIO(data)) as t:
        return t.extractfile(crate + "-41.0.0/" + path).read().decode()


def rows(folder):
    src = member(folder, "revm-bytecode", "src/opcode.rs")
    code = dict((n, int(v, 16)) for v, n in re.findall(r"(0x[0-9A-Fa-f]{2})\s*=>\s*([A-Z0-9_]+)\s*=>", src))
    src = member(folder, "revm-interpreter", "src/instructions.rs")
    body = src[src.index("const fn instruction_table_impl"):]
    body = body[:body.index("\n}")]
    found = re.findall(r"table\[([A-Z0-9_]+) as usize\] = Instruction::new\(([^;]+)\);", body)
    return sorted((code[n], n, f) for n, f in found)


if __name__ == "__main__":
    out = "opcode\tname\thandler\n" + "".join("0x%02x\t%s\t%s\n" % r for r in rows(sys.argv[1]))
    if "--write" in sys.argv:
        (PACKET / "opcodes.tsv").write_text(out)
    same = out == (PACKET / "opcodes.tsv").read_text()
    print("opcodes.tsv", "matches" if same else "DIFFERS FROM", "the published sources,", out.count("\n") - 1, "opcodes")
    sys.exit(not same)
