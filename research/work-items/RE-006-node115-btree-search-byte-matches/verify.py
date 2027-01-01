"""RE-006 node #115: exact compiled-byte matches for alloc BTreeMap search_tree bodies.

Compiles main.rs with rustc 1.95.0 (ThinLTO, opt-level 3, overflow checks), collects every
outlined alloc::collections::btree::search::search_tree instance it emits, reads each target
extent from the target .eh_frame_hdr/.eh_frame (FDE pc_range), and requires every target
byte to equal exactly one compiled body. No relocation or normalization mask is applied.

TARGETS rows: target VA, layout tag in main.rs, key type, value-layout witness, observed node
key base, observed node len word. The verifier checks the len word (movzx r8d, word
[rsi+disp32] in the prologue) and the key-compare displacement (key base + key width) in the target
bytes. The value type is a size/alignment witness only: any value with the same size and
alignment yields the same node offsets and therefore the same body.
"""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BINARY = ROOT / "artifacts" / "node" / "115" / "hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SOURCE = HERE / "main.rs"
RECORDS = HERE / "records.json"
FLAGS = ["+1.95.0", "--edition=2021", "--crate-name=btree_search", "-C", "opt-level=3",
         "-C", "overflow-checks=yes", "-C", "lto=thin", "-C", "save-temps"]
TARGETS = [
    (0x35BF3C0, "a", "u64", "[u32; 5]", 0x008, 0x13E),
    (0x35BD800, "b", "u64", "[u64; 4]", 0x168, 0x1C2),
    (0x35BDDB0, "c", "u64", "[u64; 6]", 0x218, 0x272),
    (0x35BE560, "d", "u64", "[u64; 8]", 0x2C8, 0x322),
    (0x1D65B20, "e", "u64", "[u32; 18]", 0x008, 0x37A),
    (0x4D380A0, "e", "u64", "[u32; 18]", 0x008, 0x37A),
    (0x35BD660, "f", "u64", "[u32; 2]", 0x008, 0x0BA),
    (0x35BD8A0, "g", "u64", "[u32; 3]", 0x008, 0x0E6),
    (0x35BE3B0, "h", "i32", "[u64; 2]", 0x0B8, 0x0E6),
    (0x35BF460, "i", "u64", "[u64; 22]", 0x798, 0x7F2),
    (0x35BF500, "j", "u32", "[u64; 8]", 0x2C8, 0x2F6),
]


def sections(blob):
    """(index, name, type, addr, offset, size, link, info) per section header."""
    shoff, = struct.unpack_from("<Q", blob, 0x28)
    es, num, stri = struct.unpack_from("<HHH", blob, 0x3A)
    raw = [struct.unpack_from("<IIQQQQIIQQ", blob, shoff + i * es) for i in range(num)]
    so = raw[stri][4]
    out = []
    for i, s in enumerate(raw):
        name = blob[so + s[0]: blob.index(b"\0", so + s[0])].decode("latin1")
        out.append((i, name, s[1], s[3], s[4], s[5], s[6], s[7]))
    return out


def va_reader(blob, secs):
    def read(va, n):
        for _i, _name, typ, addr, off, size, _l, _f in secs:
            if typ != 8 and addr and addr <= va and va + n <= addr + size:
                return blob[off + va - addr: off + va - addr + n]
        raise ValueError(f"VA 0x{va:x} not file-backed")
    return read


def fde_extent(blob, secs, start):
    """Binary-search .eh_frame_hdr for start and return its FDE pc_range."""
    read = va_reader(blob, secs)
    h = [s for s in secs if s[1] == ".eh_frame_hdr"][0][3]
    ver, _ptr_enc, cnt_enc, tab_enc = read(h, 4)
    if (ver, cnt_enc, tab_enc) != (1, 0x03, 0x3B):
        raise RuntimeError("unexpected .eh_frame_hdr encoding")
    count, = struct.unpack("<I", read(h + 8, 4))
    lo, hi = 0, count - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        loc, fde = struct.unpack("<ii", read(h + 12 + 8 * mid, 8))
        loc += h
        if loc == start:
            fde += h
            pcrel, rng = struct.unpack("<iI", read(fde + 8, 8))
            if fde + 8 + pcrel != start:
                raise RuntimeError(f"FDE pc_begin does not decode to 0x{start:x}")
            return rng
        if loc < start:
            lo = mid + 1
        else:
            hi = mid - 1
    raise RuntimeError(f"no FDE starts at 0x{start:x}")


def compile_instances():
    """Return (distinct outlined search_tree bodies, rustc version)."""
    ver = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    found = set()
    with tempfile.TemporaryDirectory(prefix="re006-btree-search-") as tmp:
        tmp_p = Path(tmp)
        subprocess.run(["rustc", *FLAGS, "-o", str(tmp_p / "btree_search"), str(SOURCE)],
                       cwd=tmp, check=True, capture_output=True)
        for obj_path in sorted(tmp_p.glob("btree_search.btree_search.*rcgu.o")):
            obj = obj_path.read_bytes()
            for s in sections(obj):
                if s[1].startswith(".text.") and "11search_tree" in s[1] and s[5]:
                    found.add(obj[s[4]: s[4] + s[5]])
    return sorted(found), ver


def build(binary, corrupt=None):
    if hashlib.sha256(binary).hexdigest() != SHA256:
        raise RuntimeError("target binary SHA-256 mismatch")
    secs = sections(binary)
    read = va_reader(binary, secs)
    compiled, ver = compile_instances()
    rows = []
    for va, tag, key, val, key_base, len_off in TARGETS:
        size = fde_extent(binary, secs, va)
        target = bytearray(read(va, size))
        if corrupt is not None and va == corrupt:
            target[size // 2] ^= 0x01
        target = bytes(target)
        hits = [b for b in compiled if b == target]
        if len(hits) != 1:
            raise RuntimeError(f"0x{va:x}: {len(hits)} compiled bodies equal the target")
        if b"\x44\x0f\xb7\x86" + struct.pack("<I", len_off) not in target[:16]:
            raise RuntimeError(f"0x{va:x}: len-word offset is not 0x{len_off:x}")
        width = 4 if key in ["u32", "i32"] else 8
        disp = key_base + width
        sib = 0xBE if width == 4 else 0xFE
        forms = [bytes([sib]) + struct.pack("<I", disp)]
        if disp < 0x80:
            forms.append(bytes([sib, disp]))
        if not any(f in target for f in forms):
            raise RuntimeError(f"0x{va:x}: key base 0x{key_base:x} not addressed")
        rows.append({
            "start": f"0x{va:x}", "end": f"0x{va + size:x}", "size": size,
            "layout": tag, "key": key, "value_witness": val,
            "node_key_base": f"0x{key_base:x}", "node_len_word": f"0x{len_off:x}",
            "raw_equal_bytes": size, "masked_bytes": 0,
            "sha256": hashlib.sha256(target).hexdigest(),
        })
    layouts = sorted(set(r["layout"] for r in rows))
    return {
        "work_item": "RE-006-node115-btree-search-byte-matches",
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": SHA256,
        "compiler": ver,
        "compiler_flags": FLAGS,
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
        "summary": {
            "windows": len(rows),
            "bytes": sum(r["size"] for r in rows),
            "raw_equal_windows": len(rows),
            "masked_bytes": 0,
            "distinct_layouts": len(layouts),
            "compiled_instances": len(compiled),
        },
        "windows": rows,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="regenerate records.json")
    ap.add_argument("--self-test", action="store_true", help="also run the corruption control")
    a = ap.parse_args()
    binary = BINARY.read_bytes()
    rec = build(binary)
    text = json.dumps(rec, indent=2, sort_keys=True) + "\n"
    if a.write:
        RECORDS.write_text(text, encoding="utf-8")
    elif RECORDS.read_text(encoding="utf-8") != text:
        print("records.json is stale", file=sys.stderr)
        return 1
    if a.self_test:
        try:
            build(binary, corrupt=TARGETS[0][0])
        except RuntimeError:
            pass
        else:
            print("corruption control did not fail", file=sys.stderr)
            return 1
    summary = rec["summary"]
    print("ok:", summary["windows"], "windows,", summary["bytes"], "B raw-equal,",
          summary["distinct_layouts"], "layouts")
    return 0


if __name__ == "__main__":
    sys.exit(main())
