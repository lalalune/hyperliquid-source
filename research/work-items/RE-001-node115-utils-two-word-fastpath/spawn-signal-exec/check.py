"""MIT. RE-001 #3929. Compile-only, linked ELF comparison."""
import json
import re
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
env = runpy.run_path(str(here.parent/"environment-lock/check.py"))
check, digest, run, target, pin, extents, section, spawn = (
    env[k] for k in "check digest run target pin extents section spawn".split())
start, child = 0x5c99970, 0x5c870c0
drops = (0x5c74b90, 0x5c75030)
flag = ".bss._RNvNtNtNtCsjrHSEGnQ3l9_3std3sys3pal4unix19ON_BROKEN_PIPE_USED.0"


def inputs(addresses):
    b = target.read_bytes()
    check(digest(b) == pin, "node #115")
    print(pin, run("rustc", "+1.95.0", "--version").strip())
    w = {x["start"]: x for x in json.loads(run("git", "show", "b9be388e57f2f865838ba58986b07052ed1eafab:research/byte-windows.json"))["windows"]
         if x["start"] in addresses}
    check(set(w) == set(addresses), "registry")
    extents(w)
    native = {}
    for a, row in w.items():
        native[a] = b[a-4096:row["end"]-4096]
        check(digest(native[a]) == row["target_body_sha256"], "target FDE")
    objects = []
    for d in "ab":
        obj, = sorted(Path("work/audit-exec-"+d).glob("release/deps/audit_cstr-*.std-*.o.rcgu.o"))
        objects.append(obj)
    return w, native, objects


def builds(objects, symbol):
    one, two = [section(obj, symbol) for obj in objects]
    check(one == two, "two compiler outputs")
    print(symbol, len(one[0]), digest(one[0]), len(one[1]))
    return one


def prior(row, size):
    src = row["source"]
    i = src["offset"]
    data = Path(src["path"]).read_bytes()[i:i+size]
    check(len(data) == size and digest(data) == src["body_sha256"], "prior source")
    return data


def compare(row, native, raw, fields, bindings, count):
    a = row["start"]
    check(len(native) == len(raw) and len(fields) == count, "extent and fields")
    out = bytearray(raw)
    print("compiler", raw.hex())
    for off, kind, sym, add in fields:
        typ, dest = bindings[sym]
        check(kind == "R_X86_64_"+typ and out[off:off+4] == bytes(4), "RELA")
        struct.pack_into("<i", out, off, dest+add-a-off)
        print(hex(a+off), off, kind, sym, add, hex(dest), out[off:off+4].hex())
    old = prior(row, len(raw))
    diff = [i for i, c in enumerate(old) if c != native[i]]
    print(row["id"], "prior differences", diff, "after", len(raw), digest(out), out.hex())
    check(out == native, "unmasked comparison")
    for off, _, sym, add in fields:
        bad = out.copy()
        struct.pack_into("<i", bad, off, bindings[sym][1]+1+add-a-off)
        check(bad != native, "shifted destination")
    check(bytes([out[0]^1])+out[1:] != native and out[:-1] != native, "opcode and extent")
    print("rejected", count, "individual +1 shifts, opcode flip and truncation")


def imports():
    slots = {}
    for line in run("readelf", "-Wr", target).splitlines():
        if "R_X86_64_GLOB_DAT" in line:
            p = line.split()
            slots[p[4].split("@")[0]] = ("GOTPCREL", int(p[0], 16))
    resume, = re.findall(r"^([0-9a-f]+) <_Unwind_Resume@plt>:", run("objdump", "-d", "-j", ".plt", target), re.M)
    slots["_Unwind_Resume"] = ("PLT32", int(resume, 16))
    return slots


def main():
    w, native, objects = inputs([start, spawn, child, *drops])
    bindings = imports()
    for a in drops:
        check(prior(w[a], len(native[a])) == native[a], "cleanup peer")
        name = w[a]["label"].split()[-1]
        bindings[(".text." if a == drops[1] else "")+name] = ("PLT32", a)
    raw, fields = builds(objects, w[start]["label"].split()[-1])
    writes = [(o, k, v) for o, k, n, v in fields if n == flag]
    check(writes == [(o, "R_X86_64_PC32", -5) for o in (0x1dd, 0x252)], "startup writes")
    flags = set()
    for off, _, add in writes:
        site = native[start][off-2:off+5]
        check(raw[off-2:off+5] == bytes.fromhex("c6050000000001") and
              site[:2]+site[-1:] == bytes.fromhex("c60501"), "store byte")
        flags.add(start+off+struct.unpack_from("<i", site, 2)[0]-add)
        print("startup", hex(start+off-2), site.hex())
    dest, = flags
    check(dest == 0x64ffffc, "signal byte")
    bindings[flag] = ("PC32", dest)
    for va, opcode, expected in [(0x5c8653b, "0fb605", dest), (0x5c86b7f, "e8", child)]:
        op = bytes.fromhex(opcode)
        i = va-spawn
        site = native[spawn][i:i+len(op)+4]
        check(site.startswith(op) and va+len(site)+struct.unpack("<i", site[-4:])[0] == expected, "spawn")
        print("spawn", hex(va), site.hex(), hex(expected))
    builds(objects, w[spawn]["label"].split()[-1])
    raw, fields = builds(objects, w[child]["label"].split()[-1])
    compare(w[child], native[child], raw, fields, bindings, 36)


if __name__ == "__main__":
    main()
