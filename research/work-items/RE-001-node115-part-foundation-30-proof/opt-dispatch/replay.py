"""Bind #115 ctl_byname through ctl_lookup to the whole named opt table."""
from pathlib import Path
import hashlib
import json
import runpy
import struct

HERE = Path(__file__).resolve().parent
pair = runpy.run_path(str(HERE.parent / "spin-readback/replay.py"))["pair"]
from verify import ELFFile, TARGET, SHA, read, show, imported, dest, cs, elftools

if not (hashlib.sha256(TARGET.read_bytes()).hexdigest() == SHA):
    raise AssertionError()
print("RE-001 #3906 #115", SHA, cs.__version__, elftools.__version__)
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
windows = {w["start"]: w for w in catalogue["windows"]
           if w["target"] == "node115" and "jemalloc" in w["label"]}
stream = TARGET.open("rb")
elf = ELFFile(stream)
caller = pair.body(elf, 0x38e1f0, 0x63a88a0, 228)
lookup = pair.body(elf, 0x388674, 0x636e340, 1239)
for i in [*caller.values(), *lookup.values()]:
    show(i)
if not (dest(caller[0x63a891c]) == 0x636e340):
    raise AssertionError()
if not (caller[0x63a8952].op_str == "rax"):
    raise AssertionError()
if not (caller[0x63a8913].operands[1].imm == 7):
    raise AssertionError()
for pc, name in [(0x636e36f, "strchr"), (0x636e554, "strlen"), (0x636e56c, "strncmp")]:
    if not (imported(elf, dest(lookup[pc])) == name):
        raise AssertionError()
lea = caller[0x63a890c]
root = lea.address + lea.size + lea.disp
stride = lookup[0x636e452].operands[1].imm
count_off = lookup[0x636e3b8].disp
children_off = lookup[0x636e39f].disp
name_off = lookup[0x636e3e4].disp
handler_off = caller[0x63a892f].disp
if not (handler_off == lookup[0x636e5cc].disp):
    raise AssertionError()
if not ((root, stride, count_off, children_off, name_off, handler_off) == (
    0x64da4c0, 40, 16, 24, 8, 32)):
    raise AssertionError()
rel = {a: (t, v) for a, t, v in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data())}
frame = elf.get_section_by_name(".eh_frame")
data = frame.data()
offset = 0
fdes = {}
while offset + 16 <= len(data):
    length, back, delta, extent = struct.unpack_from("<IIiI", data, offset)
    if not length:
        break
    if back == offset + 4:
        fdes[frame["sh_addr"] + offset + 8 + delta] = (offset, extent)
    offset += length + 4


def record(addr):
    raw = read(elf, ".data.rel.ro", addr, stride)
    if not (raw[0] == 1):
        raise AssertionError()
    buf = bytearray(raw)
    print("record", hex(addr), raw.hex())
    for pos in range(0, stride, 8):
        if addr + pos in rel:
            t, value = rel[addr + pos]
            if not (t == 8 and not any(raw[pos:pos+8])):
                raise AssertionError()
            print("rela", struct.pack("<QQq", addr + pos, t, value).hex())
            struct.pack_into("<Q", buf, pos, value)
    return {i: struct.unpack_from("<Q", buf, i)[0] for i in range(0, stride, 8)}


def children(parent):
    rows = {}
    for index in range(parent[count_off]):
        addr = parent[children_off] + stride * index
        row = record(addr)
        raw = read(elf, ".rodata", row[name_off], 64)
        name = raw[:raw.index(0)]
        if not (name and name not in rows):
            raise AssertionError()
        print("name", index, hex(row[name_off]), name.decode(), name.hex()+"00")
        rows[name] = index, row
    return rows


roots = children(record(root))
index, opt = roots[b"opt"]
if not (len(roots) == 13 and index == 6 and opt[handler_off] == 0):
    raise AssertionError()
options = children(opt)
if not (len(options) == 65):
    raise AssertionError()
routes = {}
for key, (idx, row) in options.items():
    pc = row[handler_off]
    at, size = fdes[pc]
    if not (not row[count_off] and not row[children_off]):
        raise AssertionError()
    target = read(elf, ".text", pc, size)
    digest = hashlib.sha256(target).hexdigest()
    w = windows[pc]
    if not (w["end"] == pc + size and w["target_body_sha256"] == digest):
        raise AssertionError()
    print("route", index, idx, key.decode(), hex(pc), size, hex(at), data[at:at+16].hex(),
          digest, w["id"], w["label"].split()[-1], w["raw_equal"])
    routes[key] = pc
if not (len(set(routes.values())) == 65):
    raise AssertionError()
if not (options[b"mutex_max_spin"][0] == 22 and routes[b"mutex_max_spin"] == 0x6370d10):
    raise AssertionError()
print("routes", len(routes), "existing raw equal", sum(windows[x]["raw_equal"] for x in routes.values()))


def agrees(key, pc):
    stem = "prof_time_res" if key == b"prof_time_resolution" else key.decode()
    return windows[pc]["label"].split()[-1] == "opt_" + stem + "_ctl"


if not (all(agrees(k, v) for k, v in routes.items())):
    raise AssertionError()
for left, right in [(b"utrace", b"xmalloc"), (b"experimental_infallible_new", b"lg_san_uaf_align"),
                    (b"mutex_max_spin", b"oversize_threshold")]:
    a, b = routes[left], routes[right]
    same = read(elf, ".text", a, fdes[a][1]) == read(elf, ".text", b, fdes[b][1])
    if not (same == (left != b"mutex_max_spin")):
        raise AssertionError()
    if not (not agrees(left, b) and not agrees(right, a)):
        raise AssertionError()
    print("rejected swapped addends", left, right, hex(a), hex(b), "body_equal", same)


def resolve(raw):
    # Initialized ctl_byname, named root and opt children only.
    name = raw.partition(b"\0")[0]
    delim = bytes([lookup[0x636e347].operands[1].imm])
    first, sep, tail = name.partition(delim)
    if first != b"opt" or not sep:
        return None
    key, sep, _ = tail.partition(delim)
    if sep or key not in options:
        return None
    i, item = options[key]
    return index, i, item[handler_off]


for key, pc in routes.items():
    path = b"opt." + key
    expected = (6, options[key][0], pc)
    if not (resolve(path) == resolve(path + b"\0.ignored") == expected):
        raise AssertionError()
    for bad in [b"." + path, path + b".", path + b".extra", b"opt.." + key,
                b"opt." + key.upper(), path + b"!"]:
        if not (resolve(bad) is None):
            raise AssertionError()
print("named routes 130 accepted 390 rejected")
print("spin", resolve(b"opt.mutex_max_spin"))
stream.close()
