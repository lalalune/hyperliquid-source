"""Compile the counter update, independently place its nine ELF relocations and verify it."""
import io
import json
import os
import shutil
import struct
import subprocess as sp
import sys
import tempfile

from elftools.elf.elffile import ELFFile
import capstone
import elftools

from common import HERE, ROOT, SCRATCH, SHA, digest, image, require, save, v
from byte_progress import compare
from fde_extents import eh_frame_records

PREVIOUS = HERE.parent / "RE-006-i3915-insert-counters"
START = 0x23fcb20
OUT = ROOT / "research/byte-windows/ob-largeengine.json"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ROLES = [
    (0x33, 4, ("IndexMap", "4hash")), (0x70, 4, ("RawTable", "4find")),
    (0xb3, 4, ("indexmap", "10or_default")), (0xfc, 4, ("L1Map", "5entry")),
    (0x16e, 4, ("VacantEntry", "12insert_entry")), (0x1ab, 4, ("VecDeque", "10insert_mut")),
    (0x20b, 2, (".rodata.",)), (0x212, 2, (".data.rel.ro.",)),
    (0x21d, 9, ("option", "expect_failed")),
]


def prepare(crate, seed):
    crate.mkdir()
    for filename in ("lib.rs", "Cargo.toml", "Cargo.lock"):
        shutil.copyfile(PREVIOUS / filename, crate / filename)
    # Five inlining choices only in temporary source copies.
    def change(path, find, replacement):
        p = crate / path
        text = p.read_text(encoding="utf-8")
        require(text.count(find) == 1, "source mismatch " + find)
        p.write_text(text.replace(find, replacement), encoding="utf-8")

    for name in ("indexmap-2.10.0", "hashbrown-0.15.4", "equivalent-1.0.2"):
        path = "../../../src/node115-risk-spot-hold-release/vendor/" + name
        short = name.split("-")[0]
        shutil.copytree(PREVIOUS / path, crate / short)
        change("Cargo.toml", path, short)
    source = "../../../src/node115-base/src/l1_map.rs"
    shutil.copyfile(PREVIOUS / source, crate / "l1_map.rs")
    change("lib.rs", source, "l1_map.rs")
    for path, stem, mode, old in [
        ("indexmap/src/map.rs", "pub fn entry(&mut self, key: K)", "always", ""),
        ("indexmap/src/map/core/entry.rs", "pub(crate) fn entry(&mut self, hash", "always", ""),
        ("indexmap/src/map.rs", "pub(crate) fn hash<Q:", "never", ""),
        ("hashbrown/src/raw/mod.rs", "pub fn find(&self, hash: u64, mut eq:", "never", "    #[inline]\n"),
        ("l1_map.rs", "pub fn or_default(self)", "always", ""),
    ]:
        change(path, old + "    " + stem, f"    #[inline({mode})]\n    " + stem)
    if seed:
        with (crate / "lib.rs").open("a") as out:
            out.write("\n" + (HERE / "seed.rs").read_text(encoding="utf-8"))


def frame(elf, section):
    raw = elf.get_section_by_name(".eh_frame").data()
    rel = elf.get_section_by_name(".rela.eh_frame")
    syms = elf.get_section(rel["sh_link"])
    pc, = [r["r_offset"] for r in rel.iter_relocations()
           if r["r_info_type"] == 2 and r["r_addend"] == 0
           and syms.get_symbol(r["r_info_sym"])["st_shndx"] == section
           and syms.get_symbol(r["r_info_sym"])["st_value"] == 0]
    size, back, initial, length = struct.unpack_from("<IIII", raw, pc - 8)
    require((back, initial) == (pc - 4, 0), "unexpected object frame")
    require(length == elf.get_section(section).data_size, "frame size")
    return raw[:24], raw[pc - 8:pc - 4 + size]


def build(seed, tests=False):
    with tempfile.TemporaryDirectory(dir=SCRATCH) as tmp:
        crate = SCRATCH / tmp / "trial"
        prepare(crate, seed)
        cmd = ["cargo", "+1.95.0", "rustc", "--offline", "--locked", "-j2",
               "--release", "--lib", "--target-dir", tmp, "--", "-Csave-temps",
               "-Crelocation-model=pie", "-Ccodegen-units=2", "-Copt-level=3"]
        env = dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=80")
        sp.run(cmd, cwd=crate, env=env, check=True, capture_output=True)
        if tests:
            check = sp.run(["cargo", "+1.95.0", "test", "--lib", "-j2", "--offline", "--locked",
                            "--target-dir", tmp], cwd=crate, env=env, capture_output=True, text=True,
                           check=True)
            print("tests", sorted(l for l in check.stdout.splitlines() if l.endswith("... ok")))
        found = []
        for p in crate.parent.glob("release/deps/book_counters-*.book_counters.*rcgu.o"):
            elf = ELFFile(io.BytesIO(p.read_bytes()))
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym.name != "low" or sym["st_info"]["type"] != "STT_FUNC":
                    continue
                index = sym["st_shndx"]
                sec = elf.get_section(index)
                require(sec.name == ".text.low" and not sym["st_value"]
                        and sec.data_size == sym["st_size"], "function extent")
                rel = elf.get_section_by_name(".rela.text.low")
                require(rel["sh_info"] == index, "RELA extent")
                rows = []
                for r in rel.iter_relocations():
                    s = syms.get_symbol(r["r_info_sym"])
                    name = s.name or elf.get_section(s["st_shndx"]).name
                    if name.startswith(".rodata."):
                        require(elf.get_section(s["st_shndx"]).data() == b"Out of bounds access",
                                "L1 map bounds literal")
                    rows.append(dict(offset=r["r_offset"], width=4, symbol=name, kind=r["r_info_type"],
                                     addend=r["r_addend"]))
                found.append((sec.data(), rows, *frame(elf, index)))
        value, = found
        return value


def disasm(im, start):
    raw = v.fde_body(im, start)
    rows = list(CS.disasm(raw, start))
    require(sum(i.size for i in rows) == len(raw), "partial decode")
    return {i.address: i for i in rows}


def calls(im, start, offsets):
    code = disasm(im, start)
    out = []
    for offset in offsets:
        row = code[start + offset]
        require(row.mnemonic == "call" and row.bytes[0] == 0xe8, "expected direct call")
        out.append(int(row.op_str, 16))
    return out


def independent_targets(im):
    # The two removal paths share the first four specializations.
    first = calls(im, 0x23f6680, (0x2e, 0x70, 0xba, 0x114))
    require(first == calls(im, 0x23f6a30, (0x2e, 0x70, 0xba, 0x114)),
            "removal siblings disagree")
    require(first == [0x2b6e540, 0x26fe6d0, 0x26f6bd0, 0x2db5950], "wrong sibling group")
    # These are existing exact sysroot rebuilds, selected by layout and role.
    for shard, start, role in [(1, 0x26d8bf0, "insert_entry"), (2, 0x24ba080, "insert_mut")]:
        windows = json.loads((ROOT / f"research/byte-windows/dep-rust-alloc-0{shard}.json").read_text(encoding="utf-8"))
        w, = [w for w in windows["windows"] if w["start"] == start]
        s = w["source"]
        b = (ROOT / s["path"]).read_bytes()[s["offset"]:s["offset"] + s["length"]]
        require(w["target"] == "node115" and role in w["label"] and not w["relocations"]
                and digest(b) == s["body_sha256"] == w["target_body_sha256"]
                and b == v.fde_body(im, start), role)
        first.append(start)
    # The independently located pending-set or_default has the same failure.
    pending, = calls(im, 0x23f6680, [0x2a0])
    require(pending == 0x2423be0, "pending specialization")
    rows = disasm(im, pending)
    def rip(site, prefix):
        row = rows[site]
        require(row.bytes.startswith(prefix) and row.size == len(prefix) + 4, "rip instruction")
        return site + row.size + struct.unpack("<i", row.bytes[-4:])[0]
    message = rip(0x2423d0e, b"\x48\x8d\x3d")
    loc = rip(0x2423d15, b"\x48\x8d\x15")
    got = rip(0x2423d21, b"\xff\x15")
    require(im.blob[im.offset(message):im.offset(message)+20] == b"Out of bounds access", "message")
    require(im.location(loc, im.relative()) == ("base/src/l1_map/entry.rs", 64, 17), "panic location")
    require(im.relative()[got] == 0x1680bd0, "expect_failed GOT")
    return first + [message, loc, got]


def place(raw, rows, destinations):
    require(len(raw) == 545 and len(rows) == len(ROLES) == len(destinations), "body or RELA count")
    placed = bytearray(raw)
    for spec, r, dst in zip(ROLES, rows, destinations, strict=True):
        off, kind, names = spec
        require(r["offset"] == off and r["kind"] == kind and r["width"] == 4
                and r["addend"] == -4 and all(k in r["symbol"] for k in names)
                and raw[off:off+4] == bytes(4), "invalid relocation")
        prefix = {2: b"\x48\x8d\x3d" if off == 0x20b else b"\x48\x8d\x15",
                  4: b"\xe8", 9: b"\xff\x15"}[kind]
        require(raw[off-len(prefix):off] == prefix, "relocation operand")
        struct.pack_into("<i", placed, off, dst+r["addend"]-(START+off))
    return bytes(placed)


def main():
    SCRATCH.mkdir(exist_ok=True, parents=True)
    im = image()
    version = sp.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("host: x86_64-unknown-linux-gnu" in version and "59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "toolchain")
    print(HERE.name, SHA, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(version.strip())
    dst = independent_targets(im)
    print("destinations", [hex(a) for a in dst])
    before, earlier, *_ = build(False)
    print("without seed", len(before), "bytes", digest(before))
    raw, rows, cie, unplaced = build(True, True)
    print("with seed", len(raw), "bytes", digest(raw), "frame", len(unplaced))
    require((raw, rows, cie, unplaced) == build(True), "two-build mismatch")
    require(len(before) == 543 and len(raw) == 545, "expected specialization controls")
    placed = place(raw, rows, dst)
    body = v.fde_body(im, START)
    stats = compare(raw, body, rows)
    require(placed == body and stats["relocation_qualified"], "full match failed")
    print("static", hex(START), stats["raw_equal_bytes"], "/ 545, linked 545/545", digest(placed))
    require(len(disasm(im, START)) == 135, "instruction count")
    entry, = [e for e in eh_frame_records(im.blob, im.sections)[1] if e["start"] == START]
    fde = bytearray(unplaced)
    struct.pack_into("<Ii", fde, 4, entry["fde"] + 4 - entry["cie"], START - (entry["fde"] + 8))
    a, b = im.offset(entry["cie"]), im.offset(entry["fde"])
    require(entry["lsda"] is None and im.blob[a:a+len(cie)] == cie and im.blob[b:b+len(fde)] == fde,
            "unwind mismatch")
    print("CIE", hex(entry["cie"]), len(cie), "FDE", hex(entry["fde"]), len(fde))
    callers = {0x23e88a0: 0x23e9f97, 0x23ea310: 0x23eba61, 0x23ebea0: 0x23eebce,
               0x23f0a80: 0x23f3c62, 0x23fcd50: 0x23fd16c}
    for f, site in callers.items():
        require(calls(im, f, [site-f]) == [START], "wrong caller")
    for idx in range(len(dst)):
        wrong = dst.copy()
        wrong[idx] += 1
        require(place(raw, rows, wrong) != body, "wrong destination accepted")
    for wrong in (rows[1:], [dict(rows[0], kind=2)] + rows[1:], [dict(rows[0], addend=0)] + rows[1:]):
        try:
            place(raw, wrong, dst)
        except AssertionError:
            continue
        raise ValueError("bad RELA accepted")
    for i in [0, 0x24, 0xca, 0xd0, 0x1e6, 0x200]:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(not compare(bytes(bad), body, rows)["relocation_qualified"], "source mutation survived")
    print("5 callers, 9 shifted destinations, 3 malformed RELA, 6 non-RELA flips checked")
    record = dict(sha256=SHA, toolchain=version, symbol="low", entry=entry, callers=callers,
                  destinations=[hex(p) for p in dst], helpers={hex(a): digest(v.fde_body(im,a)) for a in dst[:6]},
                  before=dict(length=len(before), sha256=digest(before), relocations=earlier),
                  raw_sha256=digest(raw), raw=stats, relocations=rows, linked_sha256=digest(placed),
                  cie=cie.hex(), object_fde=unplaced.hex(), placed_fde=fde.hex())
    save("counter.json", record)
    folder = HERE.relative_to(ROOT).as_posix()
    window = dict(id="node115-ob-largeengine-23fcb20", component="orderbook", target="node115",
                  label="Large perp and spot engine saturation and selected-owner insertion counters (0x23fcb20)",
                  start=START, end=entry["end"], target_body_sha256=digest(body),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Full #115 .text FDE, 5 direct callers, Rust STT_FUNC and CFI. Nine RELAs via removal and pending siblings and existing sysroot rebuilds.",
                  source=dict(path=folder+"/placed.bin", encoding="binary", offset=0, length=len(placed),
                              body_sha256=digest(placed)), evidence=folder+"/README.md", relocations=None)
    shard = (json.dumps(dict(schema_version=1, windows=[window]), indent=1)+"\n").encode()
    for path, payload in [(OUT, shard), (HERE/"placed.bin", placed), (HERE/"object.bin", raw)]:
        if "--write" in sys.argv:
            path.write_bytes(payload)
        else:
            require(path.read_bytes() == payload, path.name+" drift")
        print(path.name, digest(payload))


if __name__ == "__main__":
    main()
