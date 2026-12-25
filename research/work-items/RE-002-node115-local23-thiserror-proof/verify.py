"""Offline RE-002 #3929. Run from repository root."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
elf = ELFFile(BytesIO(node))
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, n):
    for s in segments:
        delta = va - s["p_vaddr"]
        if 0 <= delta and delta + n <= s["p_filesz"]:
            pos = s["p_offset"] + delta
            return node[pos:pos+n]
    raise ValueError(hex(va))


def rel(base, data, offset):
    return base + offset + 4 + unpack_from("<i", data, offset)[0]


def expect(va, pattern):
    code = bytes.fromhex(pattern)
    check(read(va, len(code)) == code, hex(va))


print("node115", digest(node), "literal-thiserror", node.count(b"thiserror"))
vendor = Path("src/node115-db/vendor")
derive = Path("research/work-items/RE-008-node115-foundation-eth-api-error-display")
manifest = (vendor / "thiserror-2.0.21/Cargo.toml").read_text()
check('[dependencies.thiserror-impl]\nversion = "=2.0.21"' in manifest, "impl pin")
for name in ("thiserror", "thiserror-impl"):
    check(f"vendor/{name}-2.0.21" in (derive / "Cargo.toml").read_text(), name)
expand = (vendor / "thiserror-impl-2.0.21/src/expand.rs").read_text()
check("::core::fmt::Display::fmt(#only_field, __formatter)" in expand, "derive delegation")
source = (derive / "src/lib.rs").read_text()
check("#[derive(Debug, thiserror::Error)]\npub enum EthApiError" in source, "derive")
caller_src = Path("research/work-items/RE-011-i3922-api-error-message/harness/mybin/src/main.rs")
check('E2::Api(e) => write!(f, "API error: {}", e)' in caller_src.read_text(), "consumer")

# Decode actual header rows and CIE-relative .eh_frame records.
hdr = elf.get_section_by_name(".eh_frame_hdr")
h = hdr["sh_addr"]
data = hdr.data()
check(data[:4] == bytes.fromhex("011b033b") and len(data) == 12 + 8*unpack_from("<I", data, 8)[0], "header")
index = {h+x: h+y for x, y in iter_unpack("<ii", data[12:])}
caller, shim, twin, display = 0x174c930, 0x174c6e0, 0x44dbf20, 0x5bd7df0
for va, size in [(caller, 653), (shim, 9), (twin, 9), (display, 1763), (0x1680500, 448)]:
    f = index[va]
    length, back, delta, extent = unpack_from("<IIiI", read(f, 16))
    cie = f + 4 - back
    check(f+8+delta == va and extent == size, "FDE")
    check(cie in (0xca6ed8, 0x103d604), "CIE")
    expect(cie+4, "00000000017a52" if cie == 0xca6ed8 else "00000000017a504c52")
    expect(cie+(16 if cie == 0xca6ed8 else 24), "1b0c07089001")
    if size == 9:
        check(length == 16 and read(f+16, 4) == bytes(4), "nonempty unwind program")
    print(f"pc={va:#x}+{size} fde={f:#x} cie={cie:#x}")


def compare(name, va):
    windows = json.loads(Path(f"research/byte-windows/{name}.json").read_bytes())["windows"]
    w, = [w for w in windows if w["start"] == va]
    n = w["end"] - va
    target = read(va, n)
    s = w["source"]
    off = s["offset"]
    built = Path(s["path"]).read_bytes()[off:off+n]
    check(digest(target) == w["target_body_sha256"] and digest(built) == s["body_sha256"], "body hashes")
    spec = w["relocations"]
    fields = json.loads(Path(spec["path"]).read_bytes())
    for key in spec["pointer"]:
        fields = fields[key]
    mask = set()
    for field in fields:
        i = field["offset"]
        check(field.get("width", 4) == 4 and 0 <= i <= n-4, "relocation")
        mask.update(range(i, i+4))
    diff = {i for i in range(n) if built[i] != target[i]}
    check(diff <= mask and len(mask) == 4*len(fields), "unmasked difference")
    print(f"{va:#x} target={digest(target)} source={digest(built)}")
    print(f"raw={n-len(diff)}/{n} fields={len(fields)} outside-diff={len(diff-mask)}")
    return built, target, {f["offset"]: f for f in fields}


built, actual, fields = compare("fp-evm-rpc", caller)
compare("foundation-eth-api-error-display", display)
rela = {a: v for a, t, v in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
for va in (shim, twin):
    expect(va, "488b3fff25")
    slot = rel(va, read(va, 9), 5)
    check(slot == 0x64e2288 and rela[slot] == display, "adapter")
    print(f"adapter={va:#x} {read(va,9).hex()} slot={slot:#x} Display={rela[slot]:#x}")

# Tag <37 gives index zero, which tests zero again before constructing the pair.
expect(caller+14, "0fb60e488d51dc31c04883f925480f43c24889fb488d0d")
table = rel(caller, actual, 37)
expect(caller+41, "486314814801caffe2")
check(table + unpack_from("<i", read(table, 4))[0] == 0x174c962, "outer dispatch")
expect(0x174c962, "48c74424100000000048c74424180100000048c7442420000000004885c00f84")
check(rel(caller, actual, 0x174c982-caller) == 0x174ca13, "zero arm")
expect(0x174ca13, "4889742438488d4424384889442428488d05")
expect(0x174ca29, "4889442430488d35")
expect(0x174ca35, "488d15")
expect(0x174ca3c, "488d7c2410488d4c2428ff15")
# Independently locate the template and writer, then test the three PC32s.
template = b"\x0bAPI error: \xc0\0"
ro = elf.get_section_by_name(".rodata")
check(ro.data().count(template) == 1, "template uniqueness")
literal = ro["sh_addr"] + ro.data().index(template)
writer, = [a for a, v in rela.items() if v == 0x174ded0 and rela.get(a+24) == 0x1745760]
check(read(writer+8, 16) == pack("<QQ", 24, 8), "writer layout")
expect(0x1745e9c, "488d05")
check(rel(0x1745e9c, read(0x1745e9c, 7), 3) == writer, "disjoint writer")
placements = {245: shim, 257: writer, 264: literal}


def place(destinations):
    out = bytearray(built)
    for i, dest in destinations.items():
        field = fields[i]
        check((field["kind"], field["addend"]) == (2, -4), "PC32")
        out[i:i+4] = pack("<i", dest-4-(caller+i))
    return out


def validate(out):
    for i in placements:
        check(out[i:i+4] == actual[i:i+4], f"PC32+{i}")


placed = place(placements)
validate(placed)
for i, dest in placements.items():
    print(f"+{i} {built[i:i+4].hex()} -> {placed[i:i+4].hex()} dest={dest:#x}")
print("placed raw", sum(x == y for x, y in zip(placed, actual)), "remaining fields", len(fields)-3)
# Compact fmt::write default argument case, first argument index = 0.
slot = rel(caller, actual, 280)
check(slot == 0x64df6f0 and rela[slot] == 0x1680500, "fmt::write")
expect(0x1680511, "4889cb4989d5")
expect(0x168053c, "48c745d000000000")
expect(0x1680594, "4181ffc0000000753f4c8b7dd04c89f848c1e00448c745c820000060e99d000000")
expect(0x168065e, "488b3c03488d75b8ff540308")
print(f"template={template.hex()} write={rela[slot]:#x} callback=0x1680666")
expect(display, "4883ec580fb607488d0d")
expect(display+14, "486304814801c8ffe0")
jt = rel(display, read(display, 14), 10)
for tag, variant, dest in [(3, "PoolError", 0x5bd8670), (15, "InvalidTransaction", 0x5bd8880)]:
    check("#[error(transparent)]\n    "+variant+"(" in source, variant)
    arm = jt + unpack_from("<i", read(jt+4*tag, 4))[0]
    expect(arm, "4883c7104883c458ff25")
    slot = rel(arm, read(arm, 14), 10)
    check(rela[slot] == dest, variant)
    print(f"tag={tag} arm={arm:#x} self+16 slot={slot:#x} next={dest:#x}")
try:
    validate(place({**placements, 245: twin}))
except ValueError as error:
    check(str(error) == "PC32+245", "wrong rejection")
    print("same-callee twin rejected", error)
else:
    raise ValueError("accepted wrong adapter")
