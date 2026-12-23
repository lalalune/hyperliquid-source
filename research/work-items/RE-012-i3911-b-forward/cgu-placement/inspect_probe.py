#!/usr/bin/env python3
"""Inspect one linked probe: size and direct callees of the forwarder closure body, and raw byte equality of the
probe's tokio list push/pop instances against the #115 callees of 0x5a35480. Static reads only (nm, objdump, ELF bytes)."""
import pathlib, re, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parents[4]
NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
NATIVE = [(0x581B0C0, 488, "list::Tx<T>::push"), (0x581B6B0, 517, "list::Tx<T>::push"), (0x5818E00, 510, "list::Rx<T>::pop")]


def segments(path):
    data = path.read_bytes()
    import struct
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    segs = []
    for i in range(phnum):
        p_type, _, off, va, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
        if p_type == 1:
            segs.append((va, off, filesz))
    return data, segs


def read(img, va, n):
    data, segs = img
    for base, off, size in segs:
        if base <= va < base + size:
            return data[off + va - base: off + va - base + n]
    raise ValueError(hex(va))


def relative_addends():
    import struct
    data = NODE.read_bytes()
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    out = {}
    for i in range(shnum):
        _, sh_type, _, _, off, size, _, _, _, entsize = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize)
        if sh_type == 4:
            for o in range(off, off + size, 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, o)
                if r_info & 0xFFFFFFFF == 8:
                    out[r_off] = r_add
    return out


def location(va):
    import struct
    img = segments(NODE)
    ptr = relative_addends()[va]
    length, line, col = struct.unpack("<QII", read(img, va + 8, 16))
    return f"{read(img, ptr, length).decode()}:{line}:{col}"


def vtable_loads(target):
    import struct
    data, segs = segments(NODE)
    sites = []
    for base, off, size in segs:
        chunk = data[off:off + size]
        for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", chunk):
            o = m.start()
            if o + 7 <= len(chunk) and base + o + 7 + struct.unpack_from("<i", chunk, o + 3)[0] == target:
                sites.append(base + o)
    return sites


def native_callees():
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "--start-address=0x5a35480", "--stop-address=0x5a35f48",
                          str(NODE)], capture_output=True, text=True, check=True).stdout
    return re.findall(r"call\s+([0-9a-f]+)\s", dis)


def main():
    if sys.argv[1] == "--native":
        calls = native_callees()
        for target in sorted(set(calls)):
            print(f"#115 0x5a35480 direct call 0x{target}: {calls.count(target)} site(s)")
        for site in vtable_loads(0x64B8DF8):
            print(f"#115 rip-relative lea of vtable 0x64b8df8 at {site:#x}")
        for loc in (0x64BB1D0, 0x64BB1E8):
            print(f"#115 Location {loc:#x}: {location(loc)}")
        return
    probe = pathlib.Path(sys.argv[1])
    syms = []
    for line in subprocess.run(["nm", "-S", "-C", str(probe)], capture_output=True, text=True, check=True).stdout.splitlines():
        parts = line.split(maxsplit=3)
        if len(parts) == 4 and parts[2] in "tT":
            syms.append((int(parts[0], 16), int(parts[1], 16), parts[3]))
    shims = [s for s in syms if s[2] == "core::ops::function::FnOnce::call_once{{vtable.shim}}"]
    start, size, _ = max(shims, key=lambda s: s[1])
    print(f"closure call_once shim: {size} bytes (#115 0x5a35480: 2760)")
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", f"--start-address={start:#x}",
                          f"--stop-address={start + size:#x}", str(probe)], capture_output=True, text=True, check=True).stdout
    callees = sorted({m.group(1) for m in re.finditer(r"call\s+[0-9a-f]+ <(.+)>$", dis, re.M)})
    for c in callees:
        print("  calls", c)
    for name in ("tokio::future::block_on::block_on", "tokio::runtime::park::CachedParkThread::block_on",
                 "tokio::sync::mpsc::chan::Rx<T,S>::recv", "tokio::sync::mpsc::unbounded::UnboundedSender<T>::send"):
        print(f"  out of line {name}: {sum(1 for s in syms if s[2].startswith(name))}")
    node, img = segments(NODE), segments(probe)
    for va, length, name in NATIVE:
        best = None
        for a, sz, sym in syms:
            if sym.endswith(name) and sz == length:
                eq = sum(x == y for x, y in zip(read(node, va, length), read(img, a, sz)))
                best = max(best or 0, eq)
        print(f"  #115 {va:#x} {name} {length} B: " + (f"same-size probe instance, {best}/{length} raw-equal" if best is not None else "no same-size probe instance"))


if __name__ == "__main__":
    main()
