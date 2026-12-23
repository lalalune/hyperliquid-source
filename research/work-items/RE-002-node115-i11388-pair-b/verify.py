"""MIT. Static fee-history receipt comparison. Run from the repository root."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/i11388-pair-b"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uw

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33"
POLL, CLONE, REWARD = 0x2a1fd20, 0x234ae90, 0x2355610
CASES = {CLONE: ("receipt_clone", 354), 0x23217f0: ("clone..Clone", 567),
         0x2315060: ("Vec$LT$probe..Out", 192), 0x2310540: ("Vec$LT$probe..Log", 239),
         0x2309a30: ("drop_in_place$LT$probe..Log", 57)}
SLOTS = {"_rjem_malloc": (0x64df480, "0x6355830"), "_rjem_mallocx": (0x64df590, "0x63577f0"),
         "_rjem_sdallocx": (0x64df4a0, "0x635de30"), "memcpy": (0x64df508, "memcpy"),
         "raw_vec12handle_error": (0x64df498, "0x141e264"),
         "panic_in_cleanup": (0x64df4c0, "0x1680cab")}
PLT = 0x63f0a50
RUST = ["rustc", "+1.95.0"]
COMMON = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=1"]
COMMANDS = [
    RUST + COMMON + ["--crate-type=rlib", "--crate-name=bytes", "--cfg", 'feature="std"',
                     "-Cembed-bitcode=yes", "bytes-1.11.1/src/lib.rs", "-o", "libbytes.rlib"],
    RUST + COMMON + ["--crate-type=rlib", "-Cembed-bitcode=yes", "heap.rs", "-o", "libheap.rlib"],
    RUST + COMMON + ["-Clto=thin", "-Csave-temps", "-Clinker=true", "--extern", "bytes=libbytes.rlib",
                     "--extern", "heap=libheap.rlib", "probe.rs"]]


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    cache = Path(os.environ.get("CARGO_HOME", Path.home()/".cargo")) / "registry/cache"
    archive = next(p for p in cache.glob("*/bytes-1.11.1.crate") if digest(p.read_bytes()) == CRATE)
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        path = Path(tmp)
        with tarfile.open(archive) as tar:
            tar.extractall(path, filter="data")
        for f in ("heap.rs", "probe.rs"):
            shutil.copyfile(HERE/f, path/f)
        for cmd in COMMANDS:
            subprocess.run(cmd, cwd=path, check=True,
                           env=dict(os.environ, TMPDIR=tmp, RAYON_NUM_THREADS="1", CARGO_BUILD_JOBS="1"))
        obj, = path.glob("probe.probe.*.rcgu.o")
        return obj.read_bytes()


def decode(body, va):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in cs.disasm(body, va)}
    check(sum(i.size for i in ins.values()) == len(body), "incomplete decode")
    for i in ins.values():
        if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
            check(int(i.op_str, 16) in ins, "branch outside decoded body")
    return ins


def roots(t):
    check(t.slots[0x64455a8] == hex(POLL), "fee vtable")
    for slot, value in SLOTS.values():
        if value != "memcpy":
            check(t.slots[slot] == value, "GOT referent")
    at = t._offset(".plt", PLT)
    raw = t.data[at:at+6]
    check(raw[:2] == b"\xff\x25", "resume PLT jump")
    slot = PLT + 6 + struct.unpack_from("<i", raw, 2)[0]
    names = list(t._symtab(".dynsym", ".dynstr"))
    for table, ref, kind, name in [(".rela.plt", slot, 7, "_Unwind_Resume"),
                                  (".rela.dyn", SLOTS["memcpy"][0], 6, "memcpy")]:
        r = t.secs[table]
        entries = struct.iter_unpack("<QQq", t.data[r["offset"]:r["offset"]+r["size"]])
        info, = [i for addr, i, add in entries if addr == ref and i & 0xffffffff == kind and add == 0]
        check(names[info >> 32][0] == name, "import binding")
    check(t.fdes[POLL]["end"] == POLL + 8013 and t.fdes[REWARD]["end"] == REWARD+737, "caller bounds")
    body = t.body(POLL, 8013)
    ins = decode(body, POLL)
    for site, addr in [(0x2a20d44, CLONE), (0x2a20e11, REWARD)]:
        check(ins[site].bytes == b"\xe8"+struct.pack("<i", addr-site-5), "poll edge")
    return dict(fde=t.fdes[POLL], sha256=digest(body), instructions=len(ins), resume=[raw.hex(), hex(slot)],
                vtable_slot="0x64455a8", collector=t.fdes[REWARD],
                slice=[f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}" for a,i in ins.items()
                       if 0x2a20d19 <= a < 0x2a20e20])


def place(body, va, fields):
    result = bytearray(body)
    for off, kind, add, symbol, addr in fields:
        value = int(addr, 16) + add - (va + off)
        struct.pack_into("<i", result, off, value)
    return bytes(result)


def observed_pair(va, placed, target):
    """Recognize just the reported mismatch. Qualification still requires literal equality."""
    if va != CLONE:
        return placed == target
    # Both ADDs precede a flag-independent reload and CMP, with no entry to the second ADD.
    return (placed[:0xf1] == target[:0xf1] and placed[0xf9:] == target[0xf9:]
            and target[0xf1:0x101].hex() == "4983c6284983c428488b5c24284839eb"
            and placed[0xf1:0xf9].hex() == "4983c4284983c628")


def compare(t, o):
    selected = {}
    for va, (key, size) in CASES.items():
        ((name,), sec, start, n), = [f for f in o.functions() if key in f[0][0]]
        check(not start and n == size == t.fdes[va]["end"] - va, "extent")
        selected[va] = name, sec
    symbols = {name: va for va, (name, _) in selected.items()}
    symbols["_Unwind_Resume"] = PLT
    records = {}
    for va, (name, sec) in selected.items():
        n = CASES[va][1]
        source, mask = o.body(sec, 0, n)
        target = t.body(va, n)
        ins = decode(target, va)
        fields = []
        for off, (kind, index, add) in sorted(o.relocations(sec).items()):
            symbol = o.symbol(index)
            if symbol in symbols:
                addr = symbols[symbol]
                check(kind == 4 and target[off-1] == 0xe8, "PLT32")
            else:
                addr, = [s for k, (s, _) in SLOTS.items() if symbol.endswith(k)]
                check(kind == 9, "GOTPCREL")
            check(add == -4 and source[off:off+4] == bytes(4), "RELA")
            check(any(a < va+off and a+i.size == va+off+4 for a,i in ins.items()), "operand")
            check(struct.unpack_from("<i", target, off)[0]+va+off+4 == addr, "binding")
            fields.append([off, kind, add, symbol, hex(addr)])
        check(mask == tuple((r[0],4) for r in fields), "mask")
        placed = place(source, va, fields)
        delta = [j for j in range(n) if placed[j] != target[j]]
        check(observed_pair(va, placed, target), "comparison changed")
        if va == CLONE:
            check(all(i.op_str != hex(va+0xf5) for i in ins.values() if i.mnemonic.startswith("j")),
                  "entry inside pair")
        a, b = o.frame(sec, 0), t.frame(va)
        verdict = uw.cause(a, b)
        check(verdict in ("equal", "padding") and a["sites"] == b["sites"], "unwind")
        wrong = [fields[0][:4]+[hex(int(fields[0][4], 16)+1)], *fields[1:]]
        # No code differences are accepted for qualification, including the two increments.
        controls = [placed[:-1], bytes([placed[0]^1])+placed[1:],
                    place(source, va, fields[1:]), place(source, va, wrong)]
        if va == CLONE:
            for off in [0xb4, 0xf3, 0xf8, 0x102]:
                changed = bytearray(placed)
                changed[off] ^= 1
                controls.append(bytes(changed))
        check(all(x != target and not observed_pair(va, x, target) for x in controls), "false positive")
        records[hex(va)] = dict(symbol=name, size=n, file_offset=t._offset(".text", va),
            fde=t.fdes[va], raw_fde=t._record_bytes(t.fdes[va]["fde"]).hex(), unwind=verdict,
            source_frame=a, target_frame=b, source=source.hex(), target=target.hex(), fields=fields,
            raw_equal=sum(x==y for x,y in zip(source,target)), unmasked=n-4*len(fields),
            differences=delta, qualified=placed == target, instructions=len(ins),
            source_sha256=digest(source), target_sha256=digest(target), placed_sha256=digest(placed))
    return records


def main():
    WORK.mkdir(exist_ok=True, parents=True)
    version = subprocess.check_output(RUST+["-vV"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "compiler")
    print(HERE.name, TARGET, flush=True)
    print(version.rstrip() + f"\nPython {sys.version.split()[0]}, capstone {capstone.__version__}")
    data = (ROOT/uw.TARGET).read_bytes()
    check(digest(data) == TARGET, "target")
    t = uw.Image(data, uw.TARGET_NAMES)
    caller = roots(t)
    print("poll", hex(POLL), caller["instructions"], "instructions, 8013 bytes", flush=True)
    results = []
    for i in range(2):
        results.append(compare(t, uw.Object(build())))
        print(f"build {i+1} checked", flush=True)
    check(results[0] == results[1], "repeated build")
    doc = dict(target=TARGET, bytes_crate=CRATE, rustc=version, commands=COMMANDS, caller=caller,
               inputs={f:digest((HERE/f).read_bytes()) for f in ["probe.rs","heap.rs"]},
               slots=SLOTS, rows=results[0])
    raw = json.dumps(doc, default=bytes.hex, indent=2)+"\n"
    path = HERE/"records.json"
    if sys.argv[1:] == ["--record"]:
        path.write_text(raw)
    check(raw == path.read_text(), "records drift")
    for va, row in results[0].items():
        print(va, "raw", row["raw_equal"], "/", row["size"], "outside RELA",
              row["unmasked"]-len(row["differences"]), "/", row["unmasked"],
              "placed differences", row["differences"], "unwind", row["unwind"])
    print("PASS two builds, operand bindings, 24 perturbations rejected, recorded results")


if __name__ == "__main__":
    main()
