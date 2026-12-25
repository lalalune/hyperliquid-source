"""Static Linux #115 socket setup placement from disjoint evidence."""
import base64
import gzip
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
ROOT = WORK.parents[1]
peer = runpy.run_path(str(WORK / "RE-002-node115-whole-dep-socket2-proof/verify.py"))
prior = peer["prior"]
from compare_sources import Object, source_body
from keepalive_source115 import Image, TARGET_SHA, decoded, need, sha

CLIENT = WORK / "RE-002-i3929-elf-http-read"
LOCK = WORK / "RE-002-i3929-p01-hyper-fork-client/harness/Cargo.lock"
VA = 0x2e7db50


def build(tmp):
    packages = tomllib.loads(LOCK.read_text())["package"]
    need(sha(LOCK.read_bytes()) == "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "client lock")
    pins = {p["name"]: p["checksum"] for p in packages
            if (p["name"], p["version"]) in (("socket2", "0.4.10"), ("libc", "0.2.191"))}
    vendor = runpy.run_path(str(WORK / "RE-012-node115-net-utils-offline-lock/vendor.py"))
    row, = [r for r in vendor["rows"]() if r["name"] == "libc" and r["version"] == "0.2.191"]
    libc = ROOT / "src/net-utils/vendor/libc-0.2.191"
    vendor["check"](row, vendor["read_tree"](libc))
    need(row["published_crate_sha256"] == pins["libc"], "libc lock")
    archive = prior["PREVIOUS"] / "licensed-evidence.json.gz"
    entries = json.loads(gzip.decompress(archive.read_bytes()))["entries"]
    data = base64.b64decode(entries["official-archives/socket2-0.4.10.crate"]["base64"], validate=True)
    checks = json.loads((WORK / "RE-002-node115-vendor-inventory/archive-checksums.json").read_text())
    need(sha(data) == pins["socket2"] == checks["socket2-0.4.10"], "crate pin")
    print("socket2 0.4.10", sha(data), "libc 0.2.191", pins["libc"])
    with tarfile.open(fileobj=io.BytesIO(data)) as crate:
        crate.extractall(tmp, filter="data")
    common = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
              "--crate-type=rlib", "-O", "-Ccodegen-units=1", "-Coverflow-checks=yes",
              "--cap-lints=allow", "--remap-path-prefix", f"{libc}=libc-0.2.191"]
    subprocess.run(common + [str(libc / "src/lib.rs"), "--crate-name=libc", "--edition=2021",
                             "--cfg", 'feature="std"', "-o", "liblibc.rlib"], cwd=tmp, check=True)
    subprocess.run(common + ["socket2-0.4.10/src/lib.rs", "--crate-name=socket2",
                             "--edition=2018", "--cfg", 'feature="all"', "--extern",
                             "libc=liblibc.rlib", "-Clink-dead-code=yes", "--emit=obj",
                             "-o", "socket2.o"], cwd=tmp, check=True)
    return (tmp / "socket2.o").read_bytes()


def unique_data(im, data):
    ro, = [s for s in im.secs if s["name"] == ".rodata"]
    blob = im.read(ro["address"], ro["size"])
    need(blob.count(data) == 1, "unique literal")
    return ro["address"] + blob.index(data)


def panic(im, obj):
    file, line, col, message = peer["source_site"](obj, False)
    need(file == "socket.rs", "source file")
    path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/socket2-0.4.10/src/" + file.encode()
    ptr = unique_data(im, path)
    loc, = [a for a, v in im.relative.items() if v == ptr and
            im.read(a+8, 16) == struct.pack("<QII", len(path), line, col)]
    msg = unique_data(im, message)
    source = Object(obj)
    sym, = [s for s in source.symbols(source.names.index(".symtab"))
            if "Socket$GT$11from_raw_fd17h" in s["name"] and s["info"] & 15 == 2]
    code = source.contents(sym["section"])
    fields = [x for x in source.relas() if x["owner"] == sym["section"]][-3:]
    name = fields[-1]["symbol"]["name"]
    std = json.loads((WORK / "RE-002-node115-std-table-link/linked-comparison.json").read_text())
    record, = [r for r in std["records"] if r["source_symbol"] == name]
    entry = int(record["id"].split("-")[-1], 16)
    need(sha(im.read(entry, record["length"])) == record["sha256"], "std peer")
    slot, = [a for a, v in im.relative.items() if v == entry and
             any(s["name"] == ".got" and s["address"] <= a < s["address"]+s["size"] for s in im.secs)]
    print("raw_fd", code.hex(), "RELA", [(x["offset"], x["kind"], x["addend"]) for x in fields])
    print("path/message/location/std/slot", *map(hex, (ptr, msg, loc, entry, slot)))
    print("raw_fd RELA symbols", [x["symbol"]["name"] for x in fields])
    return code[-25:], (msg, loc, slot), name


def main():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), capstone.__version__)
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(data) == TARGET_SHA, "node digest")
    print(TARGET_SHA)
    im = Image(data)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        obj = build(Path(tmp))
    cold, addresses, name = panic(im, obj)
    raw, info = source_body(obj)
    print("keepalive", raw.hex())
    print([(x["offset"], x["kind"], x["addend"], x["symbol"]["name"]) for x in info["relocations"]])


    slots = {}
    for symbol in ("socket", "fcntl", "setsockopt", "__errno_location", "bind", "close"):
        slot, = im.named[symbol]
        rel = im.relocations[slot]
        need(rel["kind"] == 6 and rel["addend"] == 0, "unique GLOB_DAT")
        slots[symbol] = slot
    helpers = []
    base, text = im.text_bytes()
    fields = info["relocations"]
    prefix = raw[:min(x["offset"] for x in fields)]
    pos = text.find(prefix)
    while pos >= 0:
        addr = base + pos
        placed = prior["apply_got"](raw, addr, fields, slots)
        if placed == text[pos:pos+len(raw)]:
            need(im.fde_of(addr) == (addr, addr+len(raw)), "helper extent")
            decoded(im, addr, addr+len(raw))
            helpers.append(addr)
        pos = text.find(prefix, pos+1)
    need(len(helpers) == 2, "two exact helper placements")
    # Reserve the independently anchored 0.5.7 server destination.
    server = next(i for i in decoded(im, *im.fde_of(0x2e6ba40)) if i.address == 0x2e6bff2)
    other = server.operands[0].imm
    signature, _ = peer["target_site"](im, 0x2e6ba40, 0x2e6bfaf, server.address, other)
    need(signature[:3] == ("sockref.rs", 89, 9) and other in helpers, "server peer")
    helper, = set(helpers) - {other}
    print("remaining helper", hex(helper), "raw differences", diff(raw, im.read(helper, len(raw))))
    print("placed helper sha256", sha(prior["apply_got"](raw, helper, fields, slots)))
    compare(im, slots, helper, other, cold, addresses, name)


def diff(a, b):
    return sum(x != y for x, y in zip(a, b, strict=True))


def compare(im, slots, helper, other, cold, addresses, name):
    records = json.loads((CLIENT / "records.json").read_text())
    need(records["target_sha256"] == TARGET_SHA, "client digest")
    row, = [r for r in records["records"] if r["start"] == VA]
    end = row["end"]
    need(im.fde_of(VA) == (VA, end), "full caller FDE")
    ins = decoded(im, VA, end)
    by_pc = {i.address: i for i in ins}
    offset = row["source_offset"]
    src = (CLIENT / "bodies.bin").read_bytes()[offset:offset+end-VA]
    need(sha(src) == row["source_body_sha256"], "client source")
    guard = by_pc[VA+99]
    need(guard.mnemonic == "js", "sign guard")
    need(src.count(cold) == 1, "unique independent raw fd panic tail")
    panic_start = src.index(cold)
    need(guard.operands[0].imm == VA + panic_start, "guard reaches source tail")
    panic_fields = dict(zip((panic_start+i for i in (3, 10, 21)), addresses, strict=True))
    expected = {}
    covered = set()
    for r in row["relocations"]:
        # Only source metadata. Ignore recorded destination, raw and got_target.
        k, s, off = r["kind"], r["symbol"], r["offset"]
        span = set(range(off, off+4))
        need(r["width"] == 4 and not span & covered
             and src[off:off+4] == bytes(4), "unresolved source field")
        covered.update(span)
        if s in slots:
            dest = slots[s]
            need(k == 9 and src[off-2:off] == b"\xff\x15", "import call")
        elif s.startswith("_ZN7socket23sys17set_tcp_keepalive17h"):
            need(k == 4 and src[off-1] == 0xe8, "PLT32 call")
            direct = off
            dest = helper
        elif off in panic_fields:
            need((k == 9 and s == name) if off == panic_start+21 else k == 2, "panic field")
            dest = panic_fields[off]
        else:
            continue
        need(r["addend"] == -4, "socket addend")
        expected[off] = struct.pack("<i", dest + r["addend"] - (VA+off))
        print(f"+{off} type={k} A=-4 {s[:40]} {dest:#x} {expected[off].hex()}")
    need(len(expected) == 23 and len(covered) == 488, "field inventory")
    path = [i for i in ins if guard.address < i.address < VA+direct-1]
    need(by_pc[VA+direct-1].mnemonic == "call" and path and
         all(i.mnemonic not in ("jmp", "ret", "ud2") for i in path), "normal path")
    target = im.read(VA, end-VA)
    need(sha(target) == row["target_body_sha256"], "caller hash")
    changed = {i for i, (a, b) in enumerate(zip(src, target, strict=True)) if a != b}
    proven = {i for off in expected for i in range(off, off+4)}
    need(changed <= covered and len(changed) == 482, "raw delta")
    need(all(expected[o] == target[o:o+4] for o in expected), "placement")
    print(f"FDE {VA:#x}..{end:#x} instructions={len(ins)} raw={len(src)-len(changed)}/{len(src)}",
          "predicted=23/122 corrected=", len(changed & proven), "remaining=", len(changed-proven))
    print("unresolved offsets", [r["offset"] for r in row["relocations"] if r["offset"] not in expected])
    for start, stop in [(0, 0x133), (panic_start, panic_start+25)]:
        need(not (set(range(start, stop)) & (covered-proven)), "complete region")
        print(f"{VA+start:#x}..{VA+stop:#x} raw differences={diff(src[start:stop],target[start:stop])} placed=0")
    wrong = struct.pack("<i", other - (VA+direct+4))
    need(wrong != target[direct:direct+4], "peer substitution")
    print("CONTROL server helper rejected", wrong.hex(), "differences", diff(wrong, expected[direct]))
    bad = bytearray(target)
    bad[panic_start+10] ^= 1
    failures = [o for o, value in expected.items() if bad[o:o+4] != value]
    need(failures == [panic_start+10], "corrupt Location displacement")
    print("CONTROL corrupt Location rejected at", failures)


if __name__ == "__main__":
    main()
