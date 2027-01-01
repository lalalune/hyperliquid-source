"""Offline RE-002 #3929. Run from the repository root with Python 3.11+."""
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tomllib

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

assert __debug__, "assertions required"
ROOT = Path("research/work-items")
W6 = ROOT / "RE-002-node115-rust-vendor-wave6-census"
W4 = ROOT / "RE-002-node115-thinlto-wave4-census"
NET = Path("src/net-utils")
PIN = NET / "vendor/pin-project-lite-0.2.19"
MAP = NET / "vendor/futures-util-0.3.31/src/future/future/map.rs"
GUARD = 0x15b4fc0
CALLERS = {0x15cf500: (0x64017a8, 395, "Http2SendRequest"),
           0x15cff30: (0x6401778, 327, "SendRequest")}
NODE = Path("artifacts/node/115/hl-node")
digest = lambda b: hashlib.sha256(b).hexdigest()
node = NODE.read_bytes()
assert digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest(node))
elf = ELFFile(NODE.open("rb"))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(addr, size):
    offset, = elf.address_offsets(addr, size)
    return node[offset:offset + size]


def archive(name, sha, file):
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    path = next(p for p in sorted((home / "registry/cache").glob(f"*/{name}.crate"))
                if digest(p.read_bytes()) == sha)
    with tarfile.open(path) as tar:
        return tar.extractfile(f"{name}/{file}").read()


def packages(path):
    return {p["name"]: p for p in tomllib.loads(path.read_text())["package"]}


def build():
    # Reuse the actual Wave 6 graph, with just one path patch in a scratch copy.
    orig = W6 / "w6_h2_hyper_tokio_exact"
    h = Path("work/l23/h")
    if not h.exists():
        shutil.copytree(orig, h)
    for f in sorted(orig.rglob("*")):
        if f.is_file() and f.name != "Cargo.lock":
            assert f.read_bytes() == (h / f.relative_to(orig)).read_bytes()
    assert sorted(p.relative_to(h) for p in sorted((h / "src").rglob("*.rs"))) == sorted(
        p.relative_to(orig) for p in sorted((orig / "src").rglob("*.rs")))
    old = orig / "Cargo.lock"
    assert "pin-project-lite" in packages(old)["futures-util"]["dependencies"]
    assert "pin-project-lite" in packages(NET / "Cargo.lock")["futures-util"]["dependencies"]
    manifest = tomllib.loads((NET / "Cargo.toml").read_text())
    assert manifest["patch"]["crates-io"]["pin-project-lite"]["path"] == "vendor/pin-project-lite-0.2.19"
    assert "dep:futures-util" in manifest["features"]["peer-stream"]
    tree = subprocess.check_output(["cargo", "+1.95.0", "tree", "--offline", "--locked",
                                    "--manifest-path", str(NET / "Cargo.toml"), "--features",
                                    "peer-stream", "-i", "pin-project-lite"], text=True)
    for dep in (PIN, MAP.parents[3], NET / "vendor/tokio-1.53.1"):
        assert str(dep.resolve()) in tree
    assert "Box::pin(unfold(" in (NET / "src/tcp/peer.rs").read_text()
    assert "pin_project!" in (MAP.parents[2] / "stream/unfold.rs").read_text()
    assert "project_replace(Self::Empty)" in (MAP.parents[2] / "unfold_state.rs").read_text()
    assert "flatten::Flatten<Map<Fut1, F>" in MAP.with_name("mod.rs").read_text()
    assert "project_replace(Self::Complete)" in MAP.read_text()
    print("net-utils peer-stream -> futures-util 0.3.31 and tokio 1.53.1 -> local pin-project-lite 0.2.19")
    lock = h / "Cargo.lock"
    shutil.copyfile(old, lock)
    cfg = f"patch.crates-io.pin-project-lite.path='../../../{PIN}'"
    for cmd in (["update", "--offline", "-p", "pin-project-lite", "--precise", "0.2.19",
                 "--config", cfg],
                ["rustc", "-j2", "--release", "--offline", "--locked", "--config", cfg,
                 "--", "-Csave-temps"]):
        subprocess.run(["cargo", "+1.95.0", *cmd], cwd=h, check=True, stdout=subprocess.DEVNULL)
    def rest(path):
        return [p for p in tomllib.loads(path.read_text())["package"]
                if p["name"] != "pin-project-lite"]
    assert rest(old) == rest(lock)
    assert packages(old)["pin-project-lite"]["version"] == "0.2.18"
    assert packages(lock)["pin-project-lite"] == packages(NET / "Cargo.lock")["pin-project-lite"] == {
        "name": "pin-project-lite", "version": "0.2.19"}
    deps = h / "target/release/deps"
    assert any(str(PIN.resolve() / "src/lib.rs") in p.read_text()
               for p in sorted(deps.glob("pin_project_lite-*.d")))
    found = []
    for path in sorted(deps.glob("*.rcgu.o")):
        with path.open("rb") as f:
            obj = ELFFile(f)
            for s in obj.iter_sections():
                if not (s.name.startswith(".text.") and "UnsafeDropInPlaceGuard" in s.name
                        and s.data_size == 244):
                    continue
                rel = obj.get_section_by_name(".rela" + s.name)
                syms = obj.get_section(rel["sh_link"])
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"],
                           syms.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
                table = obj.get_section_by_name(".gcc_except_table." + s.name[6:])
                found.append((s.data(), fields, table.data()))
    (body, fields, lsda), = found
    names = ["memcpy", "drop_in_place", "drop_slow", "drop_slow", "_Unwind_Resume",
             "panic_in_cleanup"]
    assert fields[2][3] == fields[3][3]
    assert all(x in fields[1][3] for x in ("Response", "hyper..body", "Option", "Request"))
    for (_, _, _, sym), role in zip(fields, names, strict=True):
        assert role in sym
    print("rustc 1.95.0 wave6 + local 0.2.19 guard", body.hex())
    print("ET_REL offset/type/addend/symbol", [(a, b, c, n) for (a, b, c, _), n in zip(fields, names)])
    print("guard .gcc_except_table", lsda.hex())
    return body, [(a, b, c) for a, b, c, _ in fields], lsda


pin = (PIN / "src/lib.rs").read_bytes()
assert pin == archive("pin-project-lite-0.2.19",
    "f120c8d5021b34abd2f2ffd7ee96687cbcd6c54a3e68d86b6169f4a5cd480ffe", "src/lib.rs")
assert "features" not in tomllib.loads((PIN / "Cargo.toml").read_text())
assert MAP.read_bytes() == archive("futures-util-0.3.31",
    packages(W6 / "w6_h2_hyper_tokio_exact/Cargo.lock")["futures-util"]["checksum"],
    "src/future/future/map.rs")
conn = archive("hyper-0.14.16",
    "b7ec3e62bdc98a2f0393a5048e4c30ef659440ea6e0e572965103e72bd836f55",
    "src/client/conn.rs").decode().splitlines()
print("pin lib", digest(pin), "map", digest(MAP.read_bytes()))
compiled, relocations, guard_table = build()

# Decode only the CIE/FDE form used here. The TSV supplies lookup keys, not extents.
starts = {GUARD, *CALLERS}
with open("work/index/node-115-fde.tsv") as f:
    index = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")
             if int(r["start_va"], 16) in starts}
helpers = {0x1606fd0, 0x15dc210, 0x15f1950, 0x2e8a6a0, 0x1680cab}
registry = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
            ["windows"] if r["start"] in starts | helpers}
for va in sorted(helpers):
    r = registry[va]
    assert digest(read(va, r["bytes"])) == r["target_body_sha256"]
    print("peer", hex(va), r["id"], r["bytes"], r["target_body_sha256"])


def unwind(va, n):
    row = index[va]
    f = int(row["fde_va"], 16)
    _, delta, start, size, aug, rel = struct.unpack("<IIiIBi", read(f, 21))
    cie = f + 4 - delta
    assert read(cie + 4, 11) == b"\0\0\0\0\x01zPLR\0\x01"
    assert read(cie + 23, 2) == b"\x1b\x1b"
    assert f + 8 + start == va and size == n == int(row["size"]) and aug == 4
    table = f + 17 + rel
    assert table == int(row["lsda_va"], 16)
    print("FDE", hex(f), hex(va), n, "LSDA", hex(table))
    return read(table, 44)


def pads(table):
    assert table[:4] == bytes.fromhex("ff9b2501")
    data = iter(table[5:5 + table[4]])

    def uleb():
        v = shift = 0
        while True:
            b = next(data)
            v |= (b & 127) << shift
            if b < 128:
                return v
            shift += 7

    rows = [(uleb(), uleb(), uleb(), uleb()) for _ in range(6)]
    assert next(data, None) is None
    return rows


def landing(rows, site):
    pad, = [p for start, length, p, action in rows if start <= site < start + length and not action]
    return pad


def location(ptr, line, col, suffix):
    addr = dynamic[ptr]
    length, l, c = struct.unpack("<QII", read(ptr + 8, 16))
    assert (l, c) == (line, col) and read(addr, length).endswith(suffix)


dynamic = {}
for section in (".rela.dyn", ".rela.plt"):
    rel = elf.get_section_by_name(section)
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        if r["r_info_type"] == 8:
            dynamic[r["r_offset"]] = r["r_addend"]
        elif r["r_info_type"] in (6, 7):
            dynamic[r["r_offset"]] = syms.get_symbol(r["r_info_sym"]).name
assert dynamic[0x64df508] == "memcpy"
assert dynamic[0x64dfdf8] == 0x2e8a6a0 and dynamic[0x64df4c0] == 0x1680cab
plt = next(md.disasm(read(0x63f0a50, 6), 0x63f0a50))
assert plt.mnemonic == "jmp" and dynamic[plt.address + plt.size + plt.disp] == "_Unwind_Resume"
print("GOT memcpy, Arc slow and panic_in_cleanup verified; PLT _Unwind_Resume verified")


def check_caller(va, refs, ins, table):
    # The call edge and unwind stores are tested independently of target body hashes.
    ptr, line, owner = CALLERS[va]
    assert refs[43] == 0x1606fd0 and refs[116] == GUARD
    assert refs[290] == refs[310] == 0x15dc210
    assert refs[85] == refs[158] == 0x64df508
    assert refs[318] == 0x63f0a50 and refs[324] == 0x64df4c0
    assert refs[206] == refs[263] == 0x64df730 and refs[231] == 0x64e0d10
    assert read(refs[188], 54) == b"Map must not be polled after it returned `Poll::Ready`"
    assert read(refs[245], 40) == b"internal error: entered unreachable code"
    for off, l, col in [(195, 62, 17), (252, 58, 49)]:
        location(refs[off], l, col, b"z_vendor/futures-util/src/future/future/map.rs")
        assert MAP.read_text().splitlines()[l - 1][col - 1:].startswith(
            "panic!" if l == 62 else "unreachable!")
    location(refs[220], line, 35, b"z_forks/hyper-fork/src/client/conn.rs")
    assert refs[220] == ptr
    message = read(refs[213], 40)
    assert message == b"dispatch dropped without returning error"
    assert conn[line - 1][34:].startswith('panic!("' + message.decode() + '")')
    prefix = "\n".join(conn[:line]).rsplit("impl<B> ", 1)[1]
    assert prefix.startswith(owner + "<B>") and "fn send_request_retryable" in prefix
    assert "rx.then(" in prefix and "dispatch.try_send(req)" in prefix
    rows = pads(table)
    assert landing(rows, 0x73) == 0x10d and landing(rows, 0x2a) == 0
    assert landing(rows, 0x105) == 0x128
    for off in (0x78, 0x110):
        assert ins[off].mnemonic == "mov" and ins[off].op_str == "qword ptr [r14], 1"
    assert ins[0x1b].op_str == "r15, [rsi + 8]"
    assert ins[0x63].op_str == "qword ptr [rsp + 0x118], r15"
    assert ins[0x6b].op_str == "rdi, [rsp + 0x118]"
    assert ins[0x37].operands[0].imm == va + 0x43
    assert ins[0x41].operands[0].imm == va + 0xa9
    assert ins[0x88].operands[0].imm == va + 0xd2
    assert ins[0x73].mnemonic == "call" and ins[0x10d].op_str == "rbx, rax"
    assert ins[0x117].op_str == "dword ptr [rsp + 8], 5"
    assert ins[0x11c].operands[0].imm == va + 0x13a
    assert ins[0x121].mnemonic == ins[0x135].mnemonic == "call"


def reject(*args):
    try:
        check_caller(*args)
    except AssertionError:
        return
    raise AssertionError("corruption accepted")


def check_prior_link(va, source, actual, diff):
    folder = ROOT / "RE-002-node115-thinlto-external-slots-link"
    prior = json.loads((folder / "linked-comparison.json").read_bytes())
    record, = [r for r in prior["records"] if r["start"] == va]
    assert digest(source) == record["unlinked_sha256"]
    with (folder / "linked-code.bin").open("rb") as f:
        f.seek(record["source_offset"])
        linked = f.read(len(source))
    assert digest(linked) == record["source_body_sha256"]
    assert digest(actual) == record["target_body_sha256"]
    assert record["placed"] == [85, 158, 206, 231, 263, 318, 324]
    placed = {x + k for x in record["placed"] for k in range(4)}
    remaining = [k for k in range(len(actual)) if linked[k] != actual[k]]
    assert set(remaining) == set(diff) - placed
    assert all(source[i] == linked[i] for i in range(len(actual)) if i not in placed)
    assert len(actual) - len(remaining) == registry[va]["raw_equal_bytes"] == 293
    print("prior linked", digest(linked), "remaining", len(remaining), remaining)


def compare(base, va, r):
    n = r["end"] - va
    with (base / "bodies.bin").open("rb") as f:
        f.seek(r["source_offset"])
        source = f.read(n)
    actual = read(va, n)
    assert digest(source) == r["source_body_sha256"]
    assert digest(actual) == r["target_body_sha256"] == registry[va]["target_body_sha256"]
    ins = {i.address - va: i for i in md.disasm(actual, va)}
    assert sum(i.size for i in ins.values()) == n
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.mnemonic != "jmp":
            assert i.operands[0].imm - va in ins
    table = unwind(va, n)
    fields = [(x["offset"], x["kind"], x["addend"]) for x in r["relocations"]]
    refs = {}
    mask = set()
    for off, kind, addend in fields:
        assert kind in (2, 4, 9) and addend == -4
        i, = [i for start, i in ins.items() if start + i.size == off + 4]
        assert (i.imm_size if kind == 4 else i.disp_size) == 4
        dest = va + off + 4 + struct.unpack_from("<i", actual, off)[0]
        assert dest == (i.operands[0].imm if kind == 4 else i.address + i.size + i.disp)
        refs[off] = dest
        mask.update(range(off, off + 4))
    diff = [k for k in range(n) if source[k] != actual[k]]
    assert set(diff) <= mask
    if va == GUARD:
        assert n - len(diff) == registry[va]["raw_equal_bytes"]
    print("source/target", digest(source), digest(actual))
    print("raw differences", len(diff), diff, "non-field equal", n - len(mask))
    print("offset:type:destination", " ".join(f"{o}:{k}:{refs[o]:x}" for o, k, _ in fields))
    print("LSDA start,length,pad,action", pads(table))
    if va == GUARD:
        assert compiled == source and fields == relocations
        assert table == guard_table
        assert refs == {127: 0x64df508, 152: 0x15f1950, 187: 0x64dfdf8,
                        226: 0x64dfdf8, 234: 0x63f0a50, 240: 0x64df4c0}
        assert all(landing(pads(table), x) == 204 for x in (68, 101, 151))
        return
    check_prior_link(va, source, actual, diff)
    check_caller(va, refs, ins, table)
    other, = CALLERS.keys() - {va}
    reject(va, {**refs, 220: CALLERS[other][0]}, ins, table)
    damaged = bytearray(table)
    damaged[11] ^= 1  # guard landing +0x10d -> +0x10c
    reject(va, refs, ins, damaged)
    print("conn.rs", CALLERS[va][1], CALLERS[va][2], "swapped location and damaged LSDA rejected")


for packet, selected in [(W6, {GUARD}), (W4, set(CALLERS))]:
    records = json.loads((packet / "census.json").read_bytes())["records"]
    for address in sorted(selected):
        record, = [r for r in records if r["start"] == address]
        compare(packet, address, record)
