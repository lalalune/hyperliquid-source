"""Offline RE-001 #11355. Run from repository root with Python assertions enabled."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


if not __debug__:
    raise SystemExit("Assertions required")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(packet.parent / "RE-001-node115-exact-copy-registration"))
from equiv import Image, SHA
from byte_progress import compare, load_registry

assert SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Image()
print("RE-001 #11355 node115", SHA)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = Path(tmp) / "event.o"
    args = ["rustc", "+1.95.0", "--edition=2024", "-O", str(packet / "event.rs")]
    subprocess.run(args + ["--test", "-o", tmp + "/test"], check=True)
    subprocess.run([tmp + "/test", "--quiet"], check=True, capture_output=True)
    print("independent Rust guard/lane test passed")
    subprocess.run(args + ["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        symbol, = elf.get_section_by_name(".symtab").get_symbol_by_name("withdrawal_event")
        idx = symbol["st_shndx"]
        body = elf.get_section(idx).data()
        assert symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0
        assert len(body) == symbol["st_size"] == 32
        assert not any(s["sh_type"] in ("SHT_REL", "SHT_RELA") and s["sh_info"] == idx
                       for s in elf.iter_sections())
print("compiled", body.hex())
targets = [0x2bdd230, 0x54a4470]
assert sorted(s for s, e in image.frames.items() if e-s == 32 and image.read(s, 32) == body) == targets
windows = [w for w in load_registry(Path.cwd())["windows"] if w["target"] == "node115"]
owners = {w["start"]: w for w in windows}
rows = []
for s in targets:
    end = image.frames[s]
    raw, fields, complete = image.refs(s)
    assert complete and not fields and end == s + 32
    assert not any(s <= slot < end for slot in image.rel)
    result = compare(body, raw, [])
    print(hex(s), hex(end), raw.hex(), result)
    assert result["raw_equal"]
    for i in range(len(raw)):
        corrupt = bytearray(raw)
        corrupt[i] ^= 1
        assert compare(body, corrupt, [])["non_relocation_difference_offsets"] == [i]
    print("single-bit corruption rejected at all 32 byte positions")
    key = f"node115-i11355-b-withdraw-event-{s:x}"
    overlaps = [w for w in windows if w["start"] < end and w["end"] > s]
    assert _strict_all(w["id"] == key for w in overlaps)
    rows.append(dict(id=key, component="assets", target="node115", start=s, end=end,
                     label="Withdrawal event callback, tag 0x8000000000000013 and 32-byte payload",
                     target_body_sha256=hashlib.sha256(raw).hexdigest(),
                     source=dict(path=str(packet / "body.bin"), encoding="binary", offset=0,
                                 length=len(body), body_sha256=hashlib.sha256(body).hexdigest()),
                     source_kind="Independent Rust event.rs withdrawal_event object symbol",
                     boundary_basis="Complete .text FDE, straight-line return and callback xref",
                     evidence=str(packet / "offline.log")))

def decode(start):
    size = image.frames[start] - start
    return {i.address: i for i in image.md.disasm(image.read(start, size), start)}

for parent, site, target, callee, sink in [
    (0x2c46270, 0x2c47120, targets[0], 0x2a80930, 0x64e6ad0),
    (0x55aa140, 0x55ab02f, targets[1], 0x5479df0, 0x64e6ad0),
    (0x55ab210, 0x55ac0ff, targets[1], 0x5479b60, 0x64ebc18),
]:
    outer = decode(parent)
    lea = outer[site]
    assert lea.mnemonic == "lea" and lea.op_str.startswith("rax, [rip")
    assert site + lea.size + lea.disp == target
    store = outer[site + lea.size]
    assert (store.mnemonic, store.op_str) == ("mov", "qword ptr [rsp], rax")
    call = next(i for a, i in outer.items() if a > site and i.mnemonic == "call")
    assert call.op_str == hex(callee)
    assert owners[callee]["component"] == "assets" and owners[callee]["end"] == image.frames[callee]
    inner = decode(callee)
    assert [i.mnemonic for i in list(inner.values())[:6]] == ["push"] * 6
    assert inner[callee+10].op_str == "rsp, 0x118" and inner[callee+10].mnemonic == "sub"
    load = inner[callee+0x155]
    assert load.mnemonic == "mov" and load.op_str == "rax, qword ptr [rsp + 0x150]"
    callback = inner[callee+0x1c1]
    assert (callback.mnemonic, callback.op_str) == ("call", "rax")
    assert inner[callback.address-10].op_str == "rdi, [rsp + 0x60]"
    assert inner[callback.address-5].op_str == "rsi, [rsp + 0x40]"
    log = inner[callee+0x1e1]
    assert log.mnemonic == "call" and log.address + log.size + log.disp == sink
    print("parent", hex(parent), "callback", hex(target), owners[callee]["id"])
    for i in (lea, store, call, load, callback, log):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    print("sink", hex(sink), "relative addend", hex(image.rel[sink]))

files = {"body.bin": body, "candidates.json": (json.dumps(
    {"schema_version": 1, "windows": rows}, indent=2) + "\n").encode()}
for name, data in files.items():
    if sys.argv[1:] == ["--emit"]:
        (packet / name).write_bytes(data)
    else:
        assert (packet / name).read_bytes() == data
print("PASS two full FDEs, 64/64 raw bytes, no masks")
