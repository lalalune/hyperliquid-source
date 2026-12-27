"""Static RE-001 comparison of the Nibbles formatter on #115."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import compare
from fde_extents import fde_extents
from vaults_registry_i3925 import load, upsert_windows

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, END = 0x5bcc570, 0x5bcc6b2
BIN, DOC = HERE / "debug.bin", HERE / "comparison.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_debug(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j3",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out, "--", "-Csave-temps"],
                   check=True)
    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in
               (Path(out) / "release/deps").glob("nybbles_debug-*.nybbles_debug.*.rcgu.o")]
    funcs = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_size"] and s["st_info"]["type"] == "STT_FUNC"]
    (obj, sym), = [(o, s) for o, s in funcs if "Nibbles" in s.name and "Debug" in s.name]
    (unit, helper), = [(o, s) for o, s in funcs if "LowerHex" in s.name and "ruint" in s.name]
    text = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == text.data_size == END-A
    rels = obj.get_section_by_name(".rela"+text.name)
    syms = obj.get_section(rels["sh_link"])
    fields = []
    for r in rels.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        dest, kind = {0xed: (0x5bd39f0, 2), 0x10e: (0x940a3c, 2),
                      0x119: (0x64df6f0, 9), 0x137: (0x940a31, 2)}[r["r_offset"]]
        assert r["r_info_type"] == kind and r["r_addend"] == -4
        f = dict(offset=r["r_offset"], width=4, addend=-4, symbol=name, kind=kind, destination=dest)
        if dest == 0x5bd39f0:
            assert name.removeprefix(".text.") == helper.name
        elif kind == 9:
            assert name.endswith("4core3fmt5write")
        else:
            literal = obj.get_section(s["st_shndx"]).data()
            assert s["st_value"] == 0 and b"Nibbles(0x" in literal
            f["literal"] = literal.hex()
        fields.append(f)
    assert len(fields) == 4
    h = unit.get_section(helper["st_shndx"])
    assert helper["st_value"] == 0 and helper["st_size"] == h.data_size
    rels = unit.get_section_by_name(".rela"+h.name)
    hfields = [dict(offset=r["r_offset"], kind=r["r_info_type"], width=4, addend=r["r_addend"])
               for r in rels.iter_relocations()]
    return text.data(), sym.name, fields, h.data(), hfields


def qualify(raw, native, fields):
    assert len(raw) == len(native), "length"
    m = compare(raw, native, fields)
    assert m["relocation_qualified"], "literal"
    for r in fields:
        off = r["offset"]
        assert A+off+4+struct.unpack_from("<i", native, off)[0] == r["destination"], "destination"
    return m


def run(out):
    image = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(image) == SHA
    elf = ELFFile(io.BytesIO(image))

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    fdes = {r["start"]: r["end"] for r in fde_extents(image)[1]}
    assert fdes[A] == END and fdes[0x5bcc1b0] == 0x5bcc3ac
    assert read(0x5bcc2aa, 3) == b"\x48\x8d\x05"
    assert 0x5bcc2b1+struct.unpack("<i", read(0x5bcc2ad, 4))[0] == A
    assert read(0x440cf6, 13) == b"add_leaf key "
    assert (0x64df6f0, 8, 0x1680500) in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
    raw, name, fields, h, hfields = compile_debug(out)
    size = len(h)
    assert size == fdes[0x5bd39f0]-0x5bd39f0
    helper_check = compare(h, read(0x5bd39f0, size), hfields)
    assert helper_check["relocation_qualified"]
    print("uncredited LowerHex", sha(h), helper_check)
    for r in fields:
        if "literal" in r:
            literal = bytes.fromhex(r["literal"])
            assert read(r["destination"], len(literal)) == literal
    native = read(A, END-A)
    metrics = qualify(raw, native, fields)
    print(SHA, hex(A), hex(END), sha(raw), name)
    print(metrics)
    print("LowerHex object / target lengths", size, fdes[0x5bd39f0]-0x5bd39f0)
    for off, why in [(0, "literal"), (0xed, "destination"), (None, "length")]:
        bad = bytearray(native)
        if off is None:
            bad.pop()
        else:
            bad[off] ^= 1
        try:
            qualify(raw, bad, fields)
        except AssertionError as e:
            assert str(e) == why
            print("rejected", off, why)
        else:
            raise AssertionError("corruption accepted")
    return raw, dict(start=A, end=END, target_sha256=SHA, target_body_sha256=sha(native),
                     source_body_sha256=sha(raw), symbol=name, comparison=metrics, relocations=fields,
                     lower_hex_sha256=sha(h), lower_hex_check=helper_check, lower_hex_fields=hfields)


EXPECTED_OFFLINE_LOG_EXACT = ["uncredited LowerHex b2c0043bae895919acc4af2b9013f19ab65a0507913e5712a78e915dccb89481 {'bytes': 428, 'raw_equal_bytes': 399, 'relocation_bytes': 32, 'non_relocation_bytes': 396, 'equal_non_relocation_bytes': 396, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [167, 168, 169, 170, 261, 262, 263, 264, 314, 315, 316, 317, 369, 370, 371, 372, 381, 382, 383, 384, 403, 404, 405, 418, 419, 420, 424, 425, 426], 'non_relocation_difference_offsets': []}", 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 0x5bcc570 0x5bcc6b2 078f40c5a55256791ebe5d37362f1c3643508f5b64dc2abf1e88f1a2164078db _ZN62_$LT$nybbles..nibbles..Nibbles$u20$as$u20$core..fmt..Debug$GT$3fmt17h6bb75ba56a056133E', "{'bytes': 322, 'raw_equal_bytes': 309, 'relocation_bytes': 16, 'non_relocation_bytes': 306, 'equal_non_relocation_bytes': 306, 'raw_equal': False, 'relocation_qualified': True, 'raw_difference_offsets': [237, 238, 270, 271, 272, 273, 281, 282, 283, 311, 312, 313, 314], 'non_relocation_difference_offsets': []}", 'LowerHex object / target lengths 428 428', 'rejected 0 literal', 'rejected 237 destination', 'rejected None length']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    mode, out = sys.argv[1:]
    assert mode in ("--record", "--register", "--check")
    raw, doc = run(out)
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    assert BIN.read_bytes() == raw and DOC.read_bytes() == record
    w = dict(id="node115-nybbles-debug-5bcc570", component="foundation", target="node115",
             dependency="vendored-crates", start=A, end=END, target_body_sha256=doc["target_body_sha256"],
             label="nybbles 0.4.9 with ruint 1.20.0 Nibbles Debug::fmt (0x5bcc570)",
             evidence=str(DOC), source_kind="vendored Rust library compiler output",
             source=dict(path=str(BIN), encoding="binary", length=len(raw), offset=0, body_sha256=sha(raw)),
             boundary_basis="Complete #115 FDE and equal-size Debug::fmt symbol",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < END and A < v["end"]]
    if mode == "--register":
        assert hits in ([], [w])
        upsert_windows([w], shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
    else:
        assert hits == [w] and pins.items() <= reg["evidence_sha256"].items()


if __name__ == "__main__":
    main()
