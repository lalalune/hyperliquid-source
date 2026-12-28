"""RE-001 #3929. Compile an unused probe and link sysroot sections only. MIT."""
import json
import re
import struct
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

target = Path("artifacts/node/115/hl-node")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
root = 0x5c9cce0
outer = 0x5c81610
inner = 0x5c80680
helper = 0x5c78ed0
sizes = {root: 762, outer: 417, inner: 64}
suffix = ".llvm.3643936799275306673"
names = {
    "_RNvNtNtCsjrHSEGnQ3l9_3std3sys2fs9hard_link": root,
    "_RNCNvNtNtCsjrHSEGnQ3l9_3std3sys2fs9hard_link0B7_" + suffix: outer,
    "_RNCNCNvNtNtCsjrHSEGnQ3l9_3std3sys2fs9hard_link00B9_" + suffix: inner,
    "_RINvNtNtNtCsjrHSEGnQ3l9_3std3sys7helpers14small_c_string24run_with_cstr_allocatinguEB8_" + suffix: helper,
}
anon = "anon.eb89d4395b0ead844ef0b45b8b54da85."
desc, msg = (anon + n + suffix for n in ("73", "72"))


def check(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True)


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        Path(tmp, "probe.rs").write_text('fn main() { let _ = std::fs::hard_link("a", "b"); }\n', encoding="utf-8")
        run("rustc", "+1.95.0", "-O", "-Clto=thin", "-Csave-temps",
            "-Ccodegen-units=1", "probe.rs", cwd=tmp)
        obj, = Path(tmp).glob("probe.std-*.rcgu.o.rcgu.o")
        data = obj.read_bytes()
        sections = {}
        for line in run("readelf", "-WS", obj).splitlines():
            m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)", line)
            if m:
                name, off, size = m.groups()
                off = int(off, 16)
                sections[name] = data[off:off+int(size, 16)]
        for name, addr in names.items():
            syms = [s.split() for s in run("readelf", "-Ws", obj).splitlines()
                    if s.endswith(" " + name) and " FUNC " in s]
            sym, = syms
            check(int(sym[1], 16) == 0 and int(sym[2]) == sizes.get(addr, 157), "symbol")
        records = {}
        for line in run("readelf", "-Wr", obj).splitlines():
            if line.startswith("Relocation section"):
                key = line.split("'")[1].removeprefix(".rela")
                records[key] = []
            elif re.match("^[0-9a-f]{16} ", line) and key in sections:
                parts = line.split()
                if len(parts) == 7:
                    off, _, kind, _, name, sign, value = parts
                    records[key].append((int(off, 16), kind, name, int(sign+value, 16)))
        selected = [".text." + n for n, a in names.items() if a in sizes]
        selected += [".data.rel.ro." + desc, ".rodata." + msg]
        return {s: (sections[s], records.get(s, [])) for s in selected}


def place(b, objects):
    # Only the target's import table and error descriptor, no text operands.
    bindings = names.copy()
    for line in run("readelf", "-Wr", target).splitlines():
        if "R_X86_64_GLOB_DAT" in line:
            parts = line.split()
            name = parts[4].split("@")[0]
            if name in ("memcpy", "linkat", "__errno_location"):
                check(name not in bindings, "duplicate slot")
                bindings[name] = int(parts[0], 16)
    raw, reloc = objects[".data.rel.ro." + desc]
    check(reloc == [(0, "R_X86_64_64", msg, 0)] and len(raw) == 24, "descriptor")
    literal = objects[".rodata." + msg][0]
    check(len(literal) == 42 and int.from_bytes(raw[8:16], "little") == 42, "length")
    hits = [s for s, k, a in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0])
            if k == 8 and 0x63f2ba0 <= s <= 0x64eea20-24 and 0 <= a < 0x1418254
            and b[a:a+42] == literal and b[s-8192+8:s-8192+24] == raw[8:]]
    bindings[desc], = hits
    print("unique descriptor", hex(bindings[desc]), raw.hex(), literal)
    return bindings


def link(obj, base, bindings, log=False):
    raw, fields = obj
    out = bytearray(raw)
    check(len(fields) == {root: 12, outer: 8, inner: 2}[base], "count")
    for off, kind, name, add in fields:
        expected = ("PC32" if name == desc or name in names and names[name] != helper
                    else "PLT32" if name in names else "GOTPCREL")
        check(kind == "R_X86_64_" + expected and add == -4, "type/addend")
        check(0 <= off <= len(raw)-4 and out[off:off+4] == bytes(4), "field")
        value = bindings[name] + add - (base + off)
        struct.pack_into("<i", out, off, value)
        if log:
            print(hex(base), off, kind, name, add, hex(bindings[name]), out[off:off+4].hex())
    return bytes(out)


def main():
    b = target.read_bytes()
    check(digest(b) == pin, "target")
    print("RE-001 #115", pin, run("rustc", "+1.95.0", "--version").strip())
    print(run("readelf", "--version").splitlines()[0])
    windows = {w["start"]: w for w in json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
               if w["start"] in (*sizes, helper)}
    extents = {**sizes, helper: 159}
    with subprocess.Popen(["readelf", "-wf", target], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line and b"pc=" in line:
                a, z = (int(x, 16) for x in line.split(b"pc=")[1].split(b".."))
                if a in extents:
                    check(z-a == extents.pop(a) and windows[a]["end"] == z, "extent")
                    print(line.decode().strip())
    check(proc.returncode == 0 and not extents, "FDEs")
    for n, a in names.items():
        w = windows[a]
        check(n.removesuffix(suffix) in w["label"] and w["dependency"] == "rust-std", "symbol")
    print("allocator adapter", hex(helper), "fresh 157 target 159 excluded, registered placement only")
    first = build()
    check(first == build(), "repeat build")
    bindings = place(b, first)
    linked = bytearray()
    print("two builds identical selected sections and relocations")
    for n, a in names.items():
        if a == helper:
            continue
        obj = first[".text." + n]
        raw = obj[0]
        check(len(raw) == sizes[a], "section")
        out = link(obj, a, bindings, True)
        native = b[a-4096:a-4096+len(raw)]
        w = windows[a]
        s = w["source"]
        start = s["offset"]
        prior = Path(s["path"]).read_bytes()[start:start+s["length"]]
        check(digest(prior) == s["body_sha256"] and digest(native) == w["target_body_sha256"], "hash")
        diff = [i for i, (x, y) in enumerate(zip(prior, native)) if x != y]
        check(len(prior) == len(out) and out == native, "full comparison")
        print(w["id"], "raw", digest(raw), "prior differences", diff,
              "linked", digest(out), "equal", len(out))
        print("compiler", raw.hex())
        print("linked", out.hex())
        linked.extend(out)
        for off, _, key, add in obj[1]:
            shifted = bytearray(out)
            struct.pack_into("<i", shifted, off, bindings[key]+1+add-(a+off))
            check(shifted != native, "shift")
        bad = bytearray(raw)
        bad[0] ^= 1
        check(link((bad, obj[1]), a, bindings) != native, "opcode")
        print("rejected shifted placement per record", len(obj[1]), "and changed first opcode")
    Path("work/audit-hard-link.bin").write_bytes(linked)
    print("linked bundle", digest(linked))
    check(b[0x38d803d-4096:0x38d8043-4096] == bytes.fromhex("ff151d15c102"), "startup utility")
    check((0x64e9560, 8, root) in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0]), "slot")
    print("38d803d ff151d15c102 -> 64e9560 RELATIVE -> 5c9cce0")


if __name__ == "__main__":
    main()
