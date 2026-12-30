"""Independent compilation and placement for RE-002 #11390. No executable runs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, "tools")
from unwind_compare_115 import Object, SHA256, load_target, require, same_code

HERE = Path(__file__).resolve().parent
PACKET = "research/work-items/RE-002-i11390-client-value-51c3c40"
SHARD = "research/byte-windows/client-value-51c3c40.json"
BASE = Path("research/work-items/RE-001-node115-client-value-drops")
MANIFEST = "89bfbb25216ef095d68106a95f9038900a252fa27d14e255d29d967020dc713d"
RECORDS = "af6134c02d21786c6fe266c7fb8b473c1e5b1fd008f83bce77dd15510bcb4771"
SHIM = Path("research/work-items/RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs")
VENDOR = Path("src/net-utils/vendor")
TOKIO = VENDOR / "tokio-1.53.1"
PIN = VENDOR / "pin-project-lite-0.2.19"
START, SIZE = 0x51C3C40, 470
CALLS = {0x51BB1A1: (0x51BB160, 98), 0x51D6A19: (0x51D6870, 444),
         0x524C741: (0x524C6B0, 206), 0x52550D1: (0x5255090, 123), 0x5B92E11: (0x5B92C40, 680)}
GOT = {0x64E4CB0: 0x5A8B950, 0x64E4CA8: 0x5A8C0F0, 0x64DF4A0: 0x635DE30, 0x64DF4C0: 0x1680CAB}
RESUME = 0x63F0A50
BINDINGS = {38: 0x581B8C0, 143: 0x64E4CB0, 163: 0x64E4CA8, 172: 0x51AF5C0,
            196: 0x64DF4A0, 297: 0x64DF4A0, 343: 0x51E48D0, 392: 0x64E4CB0,
            412: 0x64E4CA8, 421: 0x51AF5C0, 429: 0x64DF4C0, 435: 0x64DF4C0,
            441: 0x64DF4C0, 452: 0x51C87D0, 460: RESUME, 466: 0x64DF4C0}


def digest(data):
    return sha256(data).hexdigest()


def plain(value):
    return json.loads(json.dumps(value, default=bytes.hex))


def prior():
    index = (BASE / "MANIFEST.sha256").read_bytes()
    require(digest(index) == MANIFEST, "original manifest")
    for line in index.decode().splitlines():
        expected, path = line.split()
        require(digest((BASE / path).read_bytes()) == expected, path)
    data = (BASE / "records.json").read_bytes()
    require(digest(data) == RECORDS, "original records")
    rows = json.loads(data)
    require(rows["target"] == SHA256, "image identity")
    return rows


def inputs():
    # Hash the Rust source trees before copying Tokio into a temporary directory.
    result = {str(SHIM): digest(SHIM.read_bytes())}
    for folder in (TOKIO, PIN):
        entries = [(str(p.relative_to(folder)), digest(p.read_bytes()))
                   for p in sorted((folder / "src").rglob("*.rs"))]
        result[str(folder)] = digest(json.dumps(entries).encode())
    return result


def compile_probe(inline=True):
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        shutil.copytree(TOKIO, out / "tokio")
        source = out / "tokio/src/sync/task/atomic_waker.rs"
        text = source.read_text(encoding="utf-8")
        if inline:
            for name in ("wake", "take_waker"):
                item = f"    pub(crate) fn {name}("
                require(text.count(item) == 1, "inline site")
                text = text.replace(item, "    #[inline(always)]\n" + item)
            source.write_text(text, encoding="utf-8")
        allocator = SHIM.read_text(encoding="utf-8").replace("JemShim", "Jemalloc")
        (out / "tikv_jemallocator.rs").write_text(allocator, encoding="utf-8")

        def rust(*args):
            subprocess.run(["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "-O",
                            "-Coverflow-checks=yes", "-Awarnings", *args], cwd=tmp, check=True)

        rust("--edition=2018", "--crate-type=rlib", "--crate-name=pin_project_lite",
             str((PIN / "src/lib.rs").resolve()))
        rust("--edition=2021", "--crate-type=rlib", "--crate-name=tokio", "-Ccodegen-units=64",
             "-Clinker-plugin-lto", "--cfg", 'feature="sync"', "--extern",
             "pin_project_lite=libpin_project_lite.rlib", str(out / "tokio/src/lib.rs"))
        flags = ["--edition=2024", "-Ccodegen-units=4", "--extern", "tokio=libtokio.rlib",
                 "-L", "dependency=."]
        rust("--edition=2024", "--crate-type=rlib", "tikv_jemallocator.rs")
        rust(*flags, "--crate-type=rlib", str((BASE / "up.rs").resolve()))
        rust(*flags, "--extern", "up=libup.rlib", "--extern", "tikv_jemallocator=libtikv_jemallocator.rlib",
             "--crate-type=cdylib", "-Clto=thin", "--emit=obj", str((BASE / "nested.rs").resolve()))
        records = []
        for path in sorted(out.glob("nested*.o")):
            obj = Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                if "drop_in_place$LT$nested..Value$GT$" not in names[0]:
                    continue
                raw, _ = obj.body(sec, off, size)
                fields = [[z-off, kind, add, obj.symbol(j)]
                          for z, (kind, j, add) in sorted(obj.relocations(sec).items()) if off <= z < off+size]
                records.append(dict(symbol=names[0], raw=raw.hex(), sha256=digest(raw), size=size,
                                    fields=fields, frame=plain(obj.frame(sec, off)),
                                    waker_sha256=digest(source.read_bytes()), shim_sha256=digest(allocator.encode())))
        require(len(records) == 1, "unique Value destructor")
        return records[0]


def normalized(symbol):
    return re.sub("17h[0-9a-f]{16}E$", "", symbol)


def place(rec, bindings):
    result = bytearray.fromhex(rec["raw"])
    seen = {}
    for i, kind, add, symbol in rec["fields"]:
        require(i in BINDINGS and i not in seen and add == -4, "field")
        address = BINDINGS[i]
        if address in GOT:
            op = b"\xff\x25" if i == 297 else b"\xff\x15"
            require(kind == 9 and result[i-2:i] == op, "indirect")
        else:
            require(kind == 4 and result[i-1] == 0xe8, "direct")
        require(result[i:i+4] == bytes(4), "placeholder")
        seen[i] = symbol
        result[i:i+4] = (bindings[i]+add-(START+i)).to_bytes(4, "little", signed=True)
    require(list(seen) == list(BINDINGS), "complete fields")
    return bytes(result)


def verify_frame(row, image):
    a = row["start"]
    u, target = row["unwind"], image.frame(a)
    require((u["start"], u["end"], u["fde"], u["cie"], u["lsda"]) ==
            (a, row["end"], target["fde"], target["cie_va"], target["lsda_va"]), "unwind addresses")
    require(image._record_bytes(u["fde"]).hex() == u["target_hex"], "FDE bytes")
    obj = bytes.fromhex(u["source_hex"])
    require(int.from_bytes(obj[:4], "little")+4 == len(obj) and obj[8:12] == bytes(4), "FDE header")
    require(int.from_bytes(obj[12:16], "little") == target["range"], "FDE range")
    pad = bytes(4) if a == 0x51E48D0 else b""
    require(obj[16:] == target["cfa"] + pad and u["same_fixed"] == (not pad), "CFA")
    lsda = bytes.fromhex(u["lsda_hex"])
    parsed = target["lsda"] or b""
    require(lsda == parsed + bytes((-len(parsed)) % 4), "LSDA")
    if lsda:
        pos = image._offset(".gcc_except_table", u["lsda"])
        require(image.data[pos:pos+len(lsda)] == lsda, "LSDA padding")


def compare_row(row, image, a):
    size = image.fdes[a]["end"] - a
    raw, target = bytes.fromhex(row["source"]), image.body(a, size)
    require(row["start"] == a and row["end"] == a+size == a+len(raw), "reference extent")
    require(row["target"] == target.hex(), "reference body")
    mask = set()
    for (i, kind, add, _), dest in zip(row["fields"], row["links"], strict=True):
        require(kind in (2, 4, 9) and add == -4 and raw[i:i+4] == bytes(4), "reference field")
        require(a+i-add+int.from_bytes(target[i:i+4], "little", signed=True) == dest, "destination")
        mask.update(range(i, i+4))
    require(len(mask) == 4*len(row["fields"]) == size-row["fixed"], "reference count")
    require(all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, target))), "reference fixed")
    require(sum(x == y for x, y in zip(raw, target)) == row["raw"], "reference raw")
    verify_frame(row, image)


def verify_calls(rows, image):
    calls = []
    for site, (start, size) in CALLS.items():
        require(start <= site <= start+size-5 and image.fdes[start]["end"] == start+size, "caller extent")
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site+5+int.from_bytes(call[1:], "little", signed=True) == START,
                "incoming call")
        calls.append([start, start+size, site, "call", call.hex()])
    require(calls == rows["sites"][str(START)], "recorded callers")
    for slot, addr in GOT.items():
        require(image.slots.get(slot) == hex(addr) and rows["slots"][str(slot)] == addr, "GOT")
        require(addr in image.fdes, "GOT destination")
    at = image._offset(".plt", RESUME)
    jump = image.data[at:at+6]
    require(jump[:2] == b"\xff\x25", "PLT jump")
    dest = RESUME+6+int.from_bytes(jump[2:], "little", signed=True)
    sec = image.secs[".rela.plt"]
    data = image.data[sec["offset"]:sec["offset"]+sec["size"]]
    syms = list(image._symtab(".dynsym", ".dynstr"))
    require([(syms[info >> 32][0], info & 0xffffffff, add)
             for i, info, add in struct.iter_unpack("<QQq", data) if i == dest]
            == [("_Unwind_Resume", 7, 0)], "resume binding")


def replay(rec, rows, image):
    tree = rows["windows"][hex(START)]
    raw = bytes.fromhex(rec["raw"])
    require(rec["size"] == len(raw) == SIZE == image.fdes[START]["end"]-START, "extent")
    require(raw.hex() == tree["source"] and digest(raw) == rec["sha256"], "raw object")
    require(rec["symbol"] == tree["symbol"] and tree["mode"] == "tree", "destructor")
    require(tree["links"] == list(BINDINGS.values()), "link order")
    verify_calls(rows, image)
    compare_row(tree, image, START)
    frame = image.frame(START)
    require(rec["frame"] == plain({k: v for k, v in frame.items() if k not in ("fde", "lsda_va", "cie_va")}
                                  | {"start": None}), "object unwind")
    symbols = {}
    fixed = {0x635DE30: "_rjem_sdallocx", 0x1680CAB: "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup",
             RESUME: "_Unwind_Resume"}
    checked = set()
    for current, original in zip(rec["fields"], tree["fields"], strict=True):
        i, kind, add, sym = current
        require(current[:3] == original[:3] and normalized(original[3]) == normalized(sym), "RELA role")
        dest = GOT.get(BINDINGS[i], BINDINGS[i])
        if dest in fixed:
            expected = fixed[dest]
        else:
            helper = rows["windows"][hex(dest)]
            if dest not in checked:
                compare_row(helper, image, dest)
                checked.add(dest)
            expected = helper["symbol"]
        require(original[3] == expected and symbols.setdefault(sym, dest) == dest, "reference symbol")
    require(len(set(symbols.values())) == len(symbols) == 9, "distinct roles")
    placed = place(rec, BINDINGS)
    require(placed == image.body(START, SIZE), "unmasked placement")
    return placed


def register(placed):
    source = dict(path=f"{PACKET}/placed.bin", encoding="binary", offset=0, length=SIZE,
                  body_sha256=digest(placed))
    row = dict(id="node115-i11390-client-value-51c3c40", component="foundation", dependency="rust-core",
               target="node115", start=START, end=START+SIZE,
               label="Client tree value drop with two counted senders and collection tail (0x51c3c40)",
               source=source, target_body_sha256=digest(placed),
               source_kind="Rust 1.95.0 ThinLTO object placed using observed helper, GOT and PLT addresses",
               boundary_basis="Complete Rust function and node FDE, equal CIE, CFA and ten LSDA entries.",
               evidence=f"{PACKET}/records.json", relocations=None)
    return dict(schema_version=1, windows=[row])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--capture", action="store_true")
    args = parser.parse_args()
    rows, image = prior(), load_target()
    rec = compile_probe()
    require(rec == compile_probe(), "repeat build")
    placed = replay(rec, rows, image)
    control = compile_probe(False)
    require(control["size"] == 390 and len(control["fields"]) == 17, "unmodified Tokio control")
    result = dict(node_sha256=SHA256, source=rec, control=control, prior_sha256=RECORDS,
                  inputs=inputs(), bindings=BINDINGS, calls=CALLS, target_frame=plain(image.frame(START)),
                  placed_sha256=digest(placed))
    for filename, data in (("records.json", (json.dumps(result, indent=2)+"\n").encode()),
                           ("placed.bin", placed)):
        if args.capture:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)
    registry = register(placed)
    if args.capture:
        (HERE / "window.json").write_text(json.dumps(registry, indent=2)+"\n", encoding="utf-8")
    else:
        require(json.loads(Path(SHARD).read_bytes()) == registry, "registry")
    print(SHA256)
    print("two builds agree with archived raw object, control 390 bytes with 17 fields")
    print(hex(START), "410/470 raw, 406/406 nonfields, 470/470 placed")
    print("raw", rec["sha256"], "placed", digest(placed))
    for site, (caller, size) in CALLS.items():
        print("caller", hex(caller), size, hex(site), image.body(site, 5).hex())
    for i, dest in BINDINGS.items():
        print(hex(START+i), hex(dest), placed[i:i+4].hex())
    print("LSDA", rec["frame"]["lsda"])


if __name__ == "__main__":
    main()
