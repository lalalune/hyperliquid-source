"""RE-008 #3926. Reproduce the 611-byte control and both #115 batch searches."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE / "RE-008-node115-consensus-signing-bindings"))
from verify import Object, Target, SHA, ROOT, compare, check, sha, MD

PRIOR = BASE / "RE-008-node115-hotstuff-vote-and-qc/batch-lookup-2e1f740"
SOURCE = ROOT / "src/node115-consensus/src/voting/batch_lookup.rs"
BUILD = ["rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-O", "--emit=obj",
         "batch_lookup.rs", "-o", "lookup.o"]
START = 0x2e1f740
SEARCHES = (0x24c87d0, 0x24c4f90)
MEMCMP = 0x64dfb50


def previous(text):
    prefix, rest = text.split("        if first.is_some() {\n            first\n        } else {\n")
    body, suffix = rest.rsplit("\n        }\n", 1)
    check(all(line.startswith("    ") for line in body.splitlines()), "fallback indentation")
    return prefix+"        first.or_else(|| "+(
        "\n".join(line[4:] for line in body.splitlines()).lstrip()
    )+")\n"+suffix


def build(text):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        (path / "batch_lookup.rs").write_text(text, encoding="utf-8")
        subprocess.run(BUILD, check=True, cwd=path)
        return (path / "lookup.o").read_bytes()


def historical(text, rows):
    old = previous(text)
    check(sha(old.encode()) == rows[0]["source_sha256"], "prior Rust source")
    obj = Object(build(old))
    _, section = obj.function("6lookup", 611)
    control = obj.body(section)
    check(sha(control) == rows[0]["compiler_sha256"], "original mismatch")
    check(control == bytes.fromhex((PRIOR / "compiler.hex").read_text(encoding="utf-8"))[:611], "control")
    print("Historical or_else build", len(control), sha(control))
    if "--historical" in sys.argv:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            path = Path(tmp)
            (path / "artifacts").symlink_to(ROOT / "artifacts", target_is_directory=True)
            file = path / rows[0]["source"]
            file.parent.mkdir(parents=True)
            file.write_text(old, encoding="utf-8")
            result = subprocess.check_output([sys.executable, "-B", PRIOR / "compare.py"], cwd=path)
            check(result == (PRIOR / "trace.log").read_bytes(), "prior trace")
            print("Original trace reproduced in isolation")


def check_import(target):
    table = target.sections[".rela.dyn"]
    data = target.read(".rela.dyn", table["address"], table["size"])
    (info, add), = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", data) if addr == MEMCMP]
    check((info & 0xffffffff, add) == (6, 0), "GLOB_DAT")
    address = target.sections[".dynsym"]["address"] + (info >> 32) * 24
    offset, = struct.unpack("<I", target.read(".dynsym", address, 4))
    check(target.read(".dynstr", target.sections[".dynstr"]["address"]+offset, 7) == b"memcmp\0", "memcmp")


def analyze(target, obj, section, start, dests):
    body = obj.body(section)
    actual = target.body(start)
    check(len(actual) == len(body), "whole FDE and compiler section")
    linked, fields, sites = bytearray(body), [], []
    for dest, (off, kind, add, sym, idx, value) in zip(dests, obj.relocs(section), strict=True):
        check((add, value) == (-4, 0) and body[off:off+4] == bytes(4), "RELA")
        if dest == MEMCMP:
            check(kind == 9 and not idx and sym == "memcmp", "memcmp GOT")
        else:
            check(kind == 4 and idx and "6search" in sym and body[off-1] == 0xe8, "ring call")
        struct.pack_into("<i", linked, off, dest+add-start-off)
        fields.append(dict(offset=off, type=kind, addend=add, width=4))
        sites.append(dict(symbol=sym, destination=dest))
    result = compare(body, actual, fields)
    check(result["relocation_qualified"] and linked == actual, "prediction")
    masked = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
    for pos in range(len(actual)):
        changed = bytearray(actual)
        changed[pos] ^= 1
        check(compare(body, changed, fields)["relocation_qualified"] == (pos in masked)
              and changed != linked, "instruction or placement mutation")
    print(hex(start), len(actual), result["raw_equal_bytes"], "raw,", len(actual)-len(masked),
          "unmasked,", len(fields), "edges, all one-bit-per-byte controls")
    return dict(start=start, end=start+len(body), source_section=obj.names[section],
                source_body_sha256=sha(body), target_body_sha256=sha(actual),
                prediction_sha256=sha(linked), comparison=result, relocations=fields, sites=sites)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    check_import(target)
    text = SOURCE.read_text(encoding="utf-8")
    rows = json.loads((PRIOR / "bodies.json").read_text(encoding="utf-8"))
    check(all(row["target_sha256"] == SHA for row in rows), "prior artifact")
    historical(text, rows)
    for site in (0x2e07db3, 0x2e08156):
        insn = next(MD.disasm(target.read(".text", site, 5), site))
        check(insn.mnemonic == "call" and insn.op_str == hex(START), "vote caller")
    raw = build(text)
    check(raw == build(text), "independent objects")
    obj = Object(raw)
    symbol, section = obj.function("6lookup", 613)
    caller = analyze(target, obj, section, START, (MEMCMP, SEARCHES[0], MEMCMP, SEARCHES[1]))
    caller["source_offset"] = 0
    helpers = []
    calls = [r[4] for r in obj.relocs(section) if r[1] == 4]
    check(len(set(calls)) == 2, "distinct searches")
    for idx, dest in zip(calls, SEARCHES, strict=True):
        helper = analyze(target, obj, idx, dest, (MEMCMP,)*5)
        old, = [r for r in rows if int(r["start"], 16) == dest]
        check(old["compiler_sha256"] == helper["source_body_sha256"], "unchanged search")
        helpers.append(helper)
    result = dict(target_sha256=SHA, source_sha256=sha(SOURCE.read_bytes()), build=BUILD,
                  object_sha256=sha(raw), records=[caller], search_controls=helpers)
    for name, data in (("records.json", json.dumps(result, indent=2)), ("rebuilt.hex", obj.body(section).hex())):
        dest = HERE / name
        if sys.argv[1:] == ["--write"]:
            dest.write_text(data+"\n", encoding="utf-8")
        check(dest.read_bytes() == (data+"\n").encode(), name)
    print("PASS #115 vote batch lookup, both incoming edges, two builds and 1523 mutations")


if __name__ == "__main__":
    main()
