#!/usr/bin/env python3
"""RE-007 #3916: compile the oracle mark clamp and compare it with node #115 0x38ba5d0.

  verify.py [--write]   two clean builds, bytes, fields, destinations, data, unwind record, replay, controls
"""
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as unwind  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38BA5D0, 0x38BB164
TEMPLATE = (b"\x19Mark price clamped asset=\xc0\x0c mark_price=\xc0\x14 clamped_mark_price=\xc0"
            b"\x15 external_perp_price=\xc0\x10 max_mark_price=\xc0\0")
F = "<d"
# offset, relocation type, role, expected destination (GOT slots: the slot), expected value
DATA, CODE, SLOT, LOCATION = "data", "code", "slot", "location"
MAGIC = "00003043000030450000000000000000", "00000000000030430000000000003045"
SITES = [
    (465, 4, CODE, 0x3905A40, "IntoIter dying_next"),
    (774, 4, CODE, 0x45547E0, "VecDeque binary_search_by"),
    (1041, 4, CODE, 0x45547E0, "VecDeque binary_search_by"),
    (1127, 2, DATA, 0x459788, struct.pack(F, 0.9).hex()),
    (1139, 2, DATA, 0x451210, MAGIC[0]),
    (1147, 2, DATA, 0x450170, MAGIC[1]),
    (1167, 2, DATA, 0x4592B0, struct.pack(F, 1.0).hex()),
    (1190, 9, SLOT, 0x64E1890, "round"),
    (1243, 2, DATA, 0x459090, struct.pack(F, 2.0**64).hex()),
    (1257, 2, DATA, 0x459090, struct.pack(F, 2.0**64).hex()),
    (1281, 2, DATA, 0x459360, struct.pack(F, 2.0**63).hex()),
    (1313, 2, DATA, 0x458D58, "ffffffffffffef43"),
    (1338, 2, DATA, 0x4592B0, struct.pack(F, 1.0).hex()),
    (1353, 9, SLOT, 0x64E1890, "round"),
    (1402, 2, DATA, 0x459090, struct.pack(F, 2.0**64).hex()),
    (1416, 2, DATA, 0x459090, struct.pack(F, 2.0**64).hex()),
    (1440, 2, DATA, 0x459360, struct.pack(F, 2.0**63).hex()),
    (1476, 2, DATA, 0x458D58, "ffffffffffffef43"),
    (1580, 4, CODE, 0x3CC68E0, "L1Map<Key, Settings> find"),
    (1649, 2, DATA, 0x451210, MAGIC[0]),
    (1657, 2, DATA, 0x450170, MAGIC[1]),
    (1715, 4, CODE, 0x3CE7650, "L1Map<Key, Timer> remove"),
    (1773, 4, CODE, 0x3CC83C0, "L1Map<Key, Timer> entry"),
    (1786, 4, CODE, 0x3F15C10, "Entry<Key, Timer> or_default"),
    (1848, 9, SLOT, 0x64E0FC0, "NaiveDateTime signed_duration_since"),
    (1904, 2, DATA, 0x458D50, struct.pack(F, 1e9).hex()),
    (1924, 2, DATA, 0x459010, struct.pack(F, float("inf")).hex()),
    (2133, 2, DATA, 0x451210, MAGIC[0]),
    (2141, 2, DATA, 0x450170, MAGIC[1]),
    (2148, 2, DATA, 0x7BB520, struct.pack("<7d", *(10.0**i for i in range(7))).hex()),
    (2371, 2, DATA, 0x7BB520, struct.pack("<7d", *(10.0**i for i in range(7))).hex()),
    (2442, 9, SLOT, 0x64E8090, "u32 Display fmt"),
    (2473, 9, SLOT, 0x64E5A68, "f64 Display fmt"),
    (2549, 2, CODE, 0x39158E0, "Option<f64> Debug fmt"),
    (2572, 2, DATA, 0x43F2DC, TEMPLATE.hex()),
    (2586, 9, SLOT, 0x64DF6E8, "format_inner"),
    (2612, 9, SLOT, 0x64E0C10, "RawVec<String> grow_one"),
    (2739, 2, LOCATION, 0x64768A8, None),
    (2745, 9, SLOT, 0x64DF830, "option unwrap_failed"),
    (2793, 9, SLOT, 0x64DF4A0, "_rjem_sdallocx"),
    (2823, 4, CODE, 0x3905A40, "IntoIter dying_next"),
    (2848, 2, LOCATION, 0x646E410, None),
    (2859, 9, SLOT, 0x64E4EA8, "alert"),
    (2884, 2, LOCATION, 0x6478258, None),
    (2890, 9, SLOT, 0x64DF848, "panic_const_sub_overflow"),
    (2924, 9, SLOT, 0x64DF4A0, "_rjem_sdallocx"),
    (2946, 4, CODE, 0x38EDE80, "drop_in_place Rows"),
    (2954, 4, CODE, 0x63F0A50, "_Unwind_Resume"),
    (2960, 9, SLOT, 0x64DF4C0, "panic_in_cleanup"),
]


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def demangle(name):
    return subprocess.run(["c++filt", "-i", name], capture_output=True, text=True, check=True).stdout.strip()


def matches(role, value, built):
    """The built referent agrees with the entry of SITES: data by content, code by every word of its name."""
    if role == DATA:
        return built == value
    if role == LOCATION:
        return built == "location"
    return all(word in built for word in re.findall(r"\w+", value))


def extract(path):
    elf = ELFFile(io.BytesIO(path.read_bytes()))
    table = elf.get_section_by_name(".symtab")
    found = [s for s in table.iter_symbols() if s.name.endswith("6Oracle5batch")
             and s["st_shndx"] != "SHN_UNDEF" and s["st_info"]["type"] == "STT_FUNC"]
    if not found:
        return None
    check(len(found) == 1, "ambiguous symbol")
    sym = found[0]
    pos, size = sym["st_value"], sym["st_size"]
    body, fields = elf.get_section(sym["st_shndx"]).data()[pos:pos + size], []
    for rela in elf.iter_sections():
        if rela["sh_type"] != "SHT_RELA" or rela["sh_info"] != sym["st_shndx"]:
            continue
        for r in rela.iter_relocations():
            off = r["r_offset"] - pos
            if not 0 <= off < size:
                continue
            t, name = table.get_symbol(r["r_info_sym"]), ""
            name = t.name
            check(r["r_addend"] == -4, "addend at +%d" % off)
            if t["st_shndx"] not in ("SHN_UNDEF", "SHN_ABS"):
                sec = elf.get_section(t["st_shndx"])
                if sec.name.startswith(".data.rel.ro"):
                    check(sec["sh_size"] == 24, "Location size")
                    name = "location"
                elif sec.name.startswith(".rodata"):
                    want = next((len(s[4]) // 2 for s in SITES if s[0] == off and s[2] == DATA), 0)
                    name = sec.data()[t["st_value"]:t["st_value"] + want].hex()
                elif t["st_info"]["type"] == "STT_SECTION":
                    check(t["st_value"] == 0 and sec.name.startswith(".text."), "section symbol")
                    name = sec.name[len(".text."):].removeprefix("unlikely.")
            fields.append((off, r["r_info_type"], name if re.fullmatch("location|[0-9a-f]*", name) else demangle(name)))
    return sym.name, body, sorted(fields)


def build(index):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, CARGO_HOME=tmp + "/home", CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL="0")
        for key in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS"):
            env.pop(key, None)
        cargo, common = ["cargo", "+1.95.0"], ["--offline", "--locked", "--quiet", "-j4"]
        # -Clinker=true: the compared objects are complete before the link, which is skipped.
        subprocess.run([*cargo, "rustc", "--release", *common, "--", "-Clinker=true"], check=True, cwd=HERE,
                       env=dict(env, RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps"), stderr=subprocess.DEVNULL)
        objects = [(o, extract(o)) for o in sorted(Path(tmp, "release/deps").glob("clamp-*.rcgu.o"))
                   if o.read_bytes()[:4] == b"\x7fELF"]
        hits = [(o, x) for o, x in objects if x]
        check(len(hits) == 1, "missing or ambiguous object")
        (path, (symbol, body, fields)), = hits
        run = subprocess.run([sys.executable, str(ROOT / "tools/unwind_compare_115.py"), str(path), symbol, hex(START)],
                             capture_output=True, text=True, check=True).stdout
        frame = dict(line.split(" ", 1) for line in run.splitlines()[2:])
        replay = "not run"
        if index == 0:
            out = subprocess.run([*cargo, "test", *common], check=True, cwd=HERE, env=env, capture_output=True, text=True)
            replay = re.search(r"test result: ok\. \d+ passed; 0 failed", out.stdout).group()
        return body, fields, frame, replay


class Node:
    def __init__(self):
        self.data = (ROOT / unwind.TARGET).read_bytes()
        check(sha(self.data) == SHA, "node digest")
        self.elf = ELFFile(io.BytesIO(self.data))
        self.loads = [s for s in self.elf.iter_segments() if s["p_type"] == "PT_LOAD"]
        self.fdes = {f["start"]: f["end"] for f in eh_frame_records(self.data)[1]}
        self.dyn = {p: (i, a) for p, i, a in
                    struct.iter_unpack("<QQq", self.elf.get_section_by_name(".rela.dyn").data())}
        names = self.elf.get_section_by_name(".dynsym")
        self.imports = {r["r_offset"]: names.get_symbol(r["r_info_sym"]).name
                        for r in self.elf.get_section_by_name(".rela.plt").iter_relocations()}
        check(self.fdes.get(START) == END, "FDE extent")

    def read(self, va, size):
        for s in self.loads:
            if s["p_vaddr"] <= va and va + size <= s["p_vaddr"] + s["p_filesz"]:
                return self.data[s["p_offset"] + va - s["p_vaddr"]:][:size]
        raise ValueError("unmapped %#x" % va)

    def function(self, va, value):
        """A complete FDE, or the PLT entry of the import that the source names."""
        if va in self.fdes:
            return "function %#x" % va
        stub = self.read(va, 6)
        check(stub[:2] == b"\xff\x25", "neither function nor PLT entry %#x" % va)
        name = self.imports[va + 6 + struct.unpack_from("<i", stub, 2)[0]]
        check(name == value, "import %s" % name)
        return "import " + name

    def destinations(self, body):
        """What every field of the target names, read from the node and checked against SITES."""
        out = []
        for off, kind, role, want, value in SITES:
            at = START + off + 4 + struct.unpack_from("<i", body, off)[0]
            check(at == want, "destination at +%d" % off)
            if role == DATA:
                check(self.read(at, len(value) // 2).hex() == value, "data at +%d" % off)
                fact = "data"
            elif role == LOCATION:
                check(self.dyn[at][0] == 8, "Location path")
                size, line, column = struct.unpack("<QII", self.read(at + 8, 16))
                fact = "%s:%d:%d" % (self.read(self.dyn[at][1], size).decode(), line, column)
            elif role == SLOT:
                check(self.dyn[at][0] == 8, "slot at +%d" % off)
                fact = self.function(self.dyn[at][1], value)
            else:
                fact = self.function(at, value)
            out.append(dict(offset=off, address=at, role=role, value=value, node=fact))
        return out


def compare(body, fields, captured):
    check(len(body) == len(captured) == END - START, "extent")
    check([f[:2] for f in fields] == [s[:2] for s in SITES], "relocation layout")
    mask = set()
    for (off, _, built), site in zip(fields, SITES):
        check(matches(site[2], site[4], built), "referent at +%d: %s" % (off, built))
        check(body[off:off + 4] == bytes(4), "unplaced field at +%d" % off)
        mask.update(range(off, off + 4))
    diffs = [i for i in range(len(body)) if body[i] != captured[i]]
    check(set(diffs) <= mask, "difference outside relocation fields")
    return diffs


def controls(body, fields, captured):
    """Every changed byte outside the fields and every changed field is rejected."""
    masked = {s[0] + i for s in SITES for i in range(4)}
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1 << i % 8]) + b[i + 1:]
    cases = [(flip(body, i), fields, captured) for i in range(len(body))]
    cases += [(body, fields, flip(captured, i)) for i in range(len(body)) if i not in masked]
    cases += [(body[:-1], fields, captured), (body, fields, captured + b"\xcc"), (captured, fields, captured)]
    for i, f in enumerate(fields):
        cases += [(body, fields[:i] + fields[i + 1:], captured),
                  (body, fields[:i] + [(f[0], f[1], "00" if SITES[i][2] == DATA else "other")] + fields[i + 1:], captured),
                  (body, fields[:i] + [(f[0], f[1] + 1, f[2])] + fields[i + 1:], captured)]
    for case in cases:
        try:
            compare(*case)
        except ValueError:
            continue
        raise ValueError("control accepted")
    return len(cases)


def main():
    check(sys.argv[1:] in ([], ["--write"]), "usage: verify.py [--write]")
    (ROOT / "work").mkdir(exist_ok=True)
    print(HERE.name, SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    node = Node()
    captured = node.read(START, END - START)
    facts = node.destinations(captured)
    with ThreadPoolExecutor(2) as pool:
        (body, fields, frame, replay), second = pool.map(build, range(2))
    clean = lambda fs: [(o, k, re.sub(r"\.llvm\.\d+|::h[0-9a-f]{16}$", "", n)) for o, k, n in fs]
    check((body, clean(fields), frame) == (second[0], clean(second[1]), second[2]), "two clean builds differ")
    check(set(frame) == {*unwind.FIELDS, "result"} and set(frame.values()) == {"equal"}, "unwind record %s" % frame)
    diffs = compare(body, fields, captured)
    rejected = controls(body, fields, captured)
    relocations = [dict(offset=s[0], width=4, kind=s[1],
                        addend=-4) for s in SITES]
    check(bp.compare(body, captured, relocations)["relocation_qualified"], "registry comparison")
    outside = len(body) - 4 * len(SITES)
    row = dict(component="risk", target_sha256=SHA, start=START, end=END, bytes=len(body),
               symbol="<clamp::Oracle>::batch", source_offset=0, source_body_sha256=sha(body), target_body_sha256=sha(captured),
               raw_equal=len(body) - len(diffs), outside_fields=outside, outside_fields_equal=outside,
               unwind=frame, replay=replay, controls_rejected=rejected, relocations=relocations,
               built=[dict(offset=o, name=n) for o, _, n in clean(fields)], destinations=facts)
    text = json.dumps(dict(records=[row]), indent=1, sort_keys=True) + "\n"
    print("object", body.hex())
    print("target", captured.hex())
    print(text, end="")
    for name, content in (("batch.bin", body), ("records.json", text.encode())):
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)
    print("%d/%d raw equal, %d/%d outside %d fields, %s, %d controls rejected"
          % (row["raw_equal"], len(body), outside, outside, len(SITES), replay, rejected))


if __name__ == "__main__":
    main()
