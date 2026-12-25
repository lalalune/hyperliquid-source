"""Offline #115 Map::poll placement from disjoint peer functions."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("Assertions required")

items = Path(__file__).resolve().parent.parent
root = items.parents[1]
base = "RE-002-node115-"
node = root / "artifacts/node/115/hl-node"
digest = sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {name: elf.get_section_by_name(name) for name in
                (".text", ".rodata", ".data.rel.ro", ".eh_frame", ".gcc_except_table",
                 ".got", ".rela.dyn")}
    data = {name: sec.data() for name, sec in sections.items()}


def read(name, addr, size):
    off = addr - sections[name]["sh_addr"]
    assert 0 <= off <= len(data[name]) - size
    return data[name][off:off + size]


relative = {a: v for a, typ, v in iter_unpack("<QQq", data[".rela.dyn"]) if typ == 8}
catalogue = json.loads((root / "research/catalogue/byte-coverage.json").read_bytes())
rows = {r["start"]: r for r in catalogue["windows"] if r["target"] == "node115"}
del catalogue
frames = {}
with (root / "work/index/node-115-fde.tsv").open() as f:
    next(f)
    for line in f:
        a, end, _, _, fde, cie, *_ = line.split()
        frames[int(a, 16)] = (int(end, 16), int(fde, 16), int(cie, 16))


def body(a):
    end, addr, cie = frames[a]
    # Check actual PC-relative sdata4 initial_location and range.
    _, back, disp, size = unpack_from("<IIii", read(".eh_frame", addr, 16))
    assert addr + 4 - back == cie and addr + 8 + disp == a and a + size == end
    code = read(".text", a, size)
    assert end == rows[a]["end"] and sha256(code).hexdigest() == rows[a]["target_body_sha256"]
    return code


def load(packet, name):
    return json.loads((items / (base + packet) / name).read_bytes())


wave = "thinlto-wave4-census"
records = {r["start"]: r for r in load(wave, "census.json")["records"]}
blob = (items / (base + wave) / "bodies.bin").read_bytes()
obj, = [o for o in load("tokio-map-send-raw", "local.json")["objects"]
        if o["family"] == "map_poll"]
bindings = {(k, s): v for k, s, v in load("thinlto-external-slots-link", "bindings.json")["bindings"]}
poll = 0x5d0df80
assert body(poll) == (items / (base + "utf8-want-link") / "linked-code.bin").read_bytes()[304:]
slot, = [a for a, v in relative.items() if v == poll]
read(".got", slot, 8)
malloc = relative[bindings[9, "_rjem_malloc"]]
assert rows[malloc]["label"].endswith(" _rjem_malloc")
body(malloc)
print(f"poll_want={poll:x} GOT={slot:x} malloc={malloc:x}")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def compiler(a):
    r = records[a]
    i = r["source_offset"]
    src = blob[i:i + r["end"] - a]
    assert sha256(src).hexdigest() == r["source_body_sha256"]
    return src


def peer_refs(a):
    src = compiler(a)
    code = body(a)
    fields = {r["offset"]: r for r in records[a]["relocations"]}
    refs = {}
    for ins in md.disasm(src, a):
        off = ins.address - a
        field = off + ins.size - 4
        if field in fields:
            r = fields[field]
            assert r["width"] == 4 and r["addend"] == -4
            assert ins.mnemonic == {2: "lea", 4: "call", 9: "call"}[r["kind"]]
            assert ins.size - 4 == (ins.imm_offset if r["kind"] == 4 else ins.disp_offset)
            refs[field] = a + field + 4 + unpack_from("<i", code, field)[0]
    assert refs.keys() == fields.keys()
    assert all(src[i] == v or any(p <= i < p + 4 for p in fields)
               for i, v in enumerate(code))
    return refs


def placements(peer):
    p = peer_refs(peer)
    assert p[44] == slot and p[69] == bindings[9, "_rjem_malloc"]
    callback = peer_refs(p[131])
    assert callback[138] == callback[201]
    assert p[261] == p[280]
    for helper in (callback[138], p[261]):
        assert "hyper..error..Error" in rows[helper]["label"]
        body(helper)
    body(p[116])
    print(f"peer={peer:x} pooled={p[116]:x} callback={p[131]:x} "
          f"normal={callback[138]:x} unwind={p[261]:x}")
    result = {95: p[116], 107: callback[138], 223: p[261], 236: p[261]}
    map_path = b"z_vendor/futures-util/src/future/future/map.rs"
    for field, msg, suffix, line, col in [
        (150, b"Map must not be polled after it returned `Poll::Ready`", map_path, 62, 17),
        (175, b"not dropped", b"z_forks/hyper-fork/src/client/pool.rs", 507, 29),
        (216, b"internal error: entered unreachable code", map_path, 58, 49),
    ]:
        loc = p[field + 7]
        n, l, c = unpack_from("<QII", read(".data.rel.ro", loc + 8, 16))
        assert (l, c) == (line, col) and read(".rodata", relative[loc], n).endswith(suffix)
        assert read(".rodata", p[field], len(msg)) == msg
        result[field - 28] = p[field]
        result[field - 21] = loc
    for r in obj["relocations"]:
        k, s = r["kind"], r["symbol"]
        if "5Giver9poll_want" in s:
            result[r["offset"]] = slot
        elif (k, s) in bindings:
            result[r["offset"]] = bindings[k, s]
    return result


def unwind(a):
    _, addr, cie = frames[a]
    assert read(".eh_frame", cie + 8, 17) == bytes.fromhex("017a504c5200017810079b11244b051b1b")
    length, delta = unpack_from("<Bi", read(".eh_frame", addr + 16, 5))
    assert length == 4
    lsda = addr + 17 + delta
    table = read(".gcc_except_table", lsda, 35)
    assert table[:5] == bytes.fromhex("ff9b25011e")
    it = iter(table[5:])

    def uleb():
        x = shift = 0
        while True:
            v = next(it)
            x |= (v & 127) << shift
            if v < 128:
                return x
            shift += 7

    spans = [tuple(uleb() for _ in range(4)) for _ in range(6)]
    assert next(it, None) is None
    assert spans == [(0, 91, 0, 0), (91, 8, 212, 0), (99, 86, 0, 0),
                     (185, 25, 229, 0), (219, 21, 248, 1), (240, 14, 0, 0)]
    print(f"LSDA={lsda:x} spans={spans}")


def compare(a, target, dest, verbose=False):
    # Predict each ELF expression separately. Neither instruction stream is edited.
    src = compiler(a)
    assert len(target) == len(src) == 254
    cursor = 0
    equal = True
    for r in obj["relocations"]:
        i = r["offset"]
        assert r["width"] == 4 and r["addend"] == -4
        predicted = pack("<i", dest[i] + r["addend"] - (a + i))
        equal &= src[cursor:i] == target[cursor:i] and predicted == target[i:i + 4]
        cursor = i + 4
        if verbose:
            print(f" +{i:3} type={r['kind']} S/G={dest[i]:x} field={predicted.hex()}")
    return equal and src[cursor:] == target[cursor:]


prior = "thinlto-external-slots-link"
previous = {r["start"]: r for r in load(prior, "linked-comparison.json")["records"]}
partial = (items / (base + prior) / "linked-code.bin").read_bytes()
for r in obj["relocations"]:
    print(r["offset"], r["kind"], r["addend"], r["symbol"])
print("compiler", obj["compiler_sha256"], compiler(0x15cfb50).hex())
for a, peer in [(0x15cfb50, 0x15d0530), (0x16d7640, 0x16d7740)]:
    dest = placements(peer)
    src = compiler(a)
    assert sha256(src).hexdigest() == obj["compiler_sha256"]
    assert records[a]["relocations"] == [{k: v for k, v in r.items() if k != "symbol"}
                                         for r in obj["relocations"]]
    assert len(dest) == len(obj["relocations"]) == 18
    code = body(a)
    baseline = previous[a]
    pos = baseline["source_offset"]
    before = partial[pos:pos + len(code)]
    assert sha256(before).hexdigest() == baseline["source_body_sha256"]
    assert baseline["placed"] == [57, 140, 165, 181, 206, 244, 250]
    diff = [i for i, (x, y) in enumerate(zip(before, code)) if x != y]
    assert len(diff) == 254 - baseline["after"]
    assert all(any(r["offset"] <= i < r["offset"] + 4 for r in baseline["relocations"])
               for i in diff)
    print("prior differences", diff)
    unwind(a)
    ins = {x.address - a: x for x in md.disasm(src, a)}
    assert sum(x.size for x in ins.values()) == 254
    assert [(i, x.operands[0].imm - a) for i, x in ins.items()
            if x.mnemonic.startswith("j")] == [
        (9, 119), (18, 144), (24, 82), (38, 82), (48, 113),
        (64, 169), (80, 85), (89, 185), (227, 240)]
    assert all(ins[i].mnemonic == "call" for i in [30, 55, 94, 106, 222, 235, 243, 248])
    assert compare(a, code, dest, True)
    assert not compare(a, code, {**dest, 107: dest[223]})
    assert not compare(a, code, {**dest, 32: bindings[9, "_rjem_malloc"]})
    corrupt = bytearray(code)
    corrupt[49] ^= 1
    assert not compare(a, corrupt, dest)
    dirty = [i for i, (x, y) in enumerate(zip(src, code)) if x != y]
    print(f"{a:x} compiler_diff={len(dirty)} registry_diff={len(diff)} "
          f"predicted_diff=0/254 SHA256={sha256(code).hexdigest()}")
    print("rejected: normal/unwind substitution, wrong GOT, corrupt pending branch")
