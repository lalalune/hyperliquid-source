"""Offline, compile-only crossbeam epoch TLS differential for Linux node 115."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ROOT = "/home/ubuntu/hl/code_Mainnet/z_vendor/crossbeam-epoch"
INIT = 0x26a0490
DEST = 0x26a0570
sha = lambda b: hashlib.sha256(b).hexdigest()


def check(ok, why):
    if not ok:
        raise ValueError(why)


def one(values):
    value, = values
    return value


def load(name):
    return json.loads((P.parent / name).read_bytes())


def inputs(tmp):
    lock = P.parent / "RE-002-node115-rayon-link/probe/Cargo.lock"
    packages = tomllib.loads(lock.read_text())["package"]
    cache = Path(os.getenv("CARGO_HOME", Path.home()/".cargo")) / "registry/cache"
    for name, version in [("crossbeam-utils", "0.8.23"), ("crossbeam-epoch", "0.9.20")]:
        pkg = one(x for x in packages if x["name"] == name)
        archive = name + "-" + version
        path = next(cache.glob("*/" + archive + ".crate"))
        check(pkg["version"] == version and sha(path.read_bytes()) == pkg["checksum"], archive)
        print(archive, pkg["checksum"])
        with tarfile.open(path) as tar:
            tar.extractall(tmp, filter="data")
    local = Path("src/net-utils/vendor/crossbeam-epoch-0.9.21").resolve()
    patch = tomllib.loads(Path("src/net-utils/Cargo.toml").read_text())["patch"]["crates-io"]
    check((Path("src/net-utils") / patch["crossbeam-epoch"]["path"]).resolve() == local, "patch")
    return tmp/"crossbeam-utils-0.8.23", [tmp/"crossbeam-epoch-0.9.20", local]


def build(tmp, utils, sources):
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes", "-Awarnings"]
    lib = rust + ["--crate-type=rlib", "--cfg", 'feature="default"', "--cfg", 'feature="std"']
    subprocess.run(lib + ["--crate-name=crossbeam_utils", str(utils/"src/lib.rs")], cwd=tmp, check=True)
    for source in sources:
        out = tmp / ("out-" + source.name)
        out.mkdir()
        files = sorted(source.glob("src/**/*.rs"))
        print(source.name, "src tree", sha(b"".join(str(f.relative_to(source)).encode() +
              b"\0" + hashlib.sha256(f.read_bytes()).digest() for f in files)))
        subprocess.run(lib + ["--crate-name=crossbeam_epoch", "--cfg", 'feature="alloc"',
                       "--remap-path-prefix=" + str(source) + "=" + ROOT,
                       "--extern", "crossbeam_utils=" + str(tmp/"libcrossbeam_utils.rlib"),
                       str(source/"src/lib.rs")], cwd=out, check=True)
        subprocess.run(rust + ["-Ccodegen-units=2", "-Clto=thin", "--emit=obj", "-L", str(tmp),
                        "--extern", "crossbeam_epoch=libcrossbeam_epoch.rlib", str(P/"probe.rs")],
                       cwd=out, check=True)
        for path in out.glob("*.o"):
            with path.open("rb") as stream:
                obj = ELFFile(stream)
                for sec in obj.iter_sections():
                    if sec.name.startswith(".text.") and "4lazy7destroy" in sec.name:
                        yield obj, sec


def refs(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    for r in rel.iter_relocations():
        sym = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        yield r["r_offset"], r["r_info_type"], r["r_addend"], sym


def location(obj, sym):
    data = obj.get_section(sym["st_shndx"])
    off, kind, add, string = one(refs(obj, data))
    check((off, kind) == (0, 1) and len(data.data()) == 24, "location relocation")
    size, line, col = struct.unpack_from("<QII", data.data(), 8)
    path = obj.get_section(string["st_shndx"]).data()[add:add+size]
    check(path == (ROOT + "/src/internal.rs").encode(), "location file")
    return size, line, col


def reference(ins):
    op = ins.operands[-1]
    if op.type == cs.x86.X86_OP_IMM:
        return op.imm
    check(op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP, "RIP")
    return ins.address + ins.size + op.mem.disp


def cfg(body, start):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(body, start)}
    check(sum(i.size for i in ins.values()) == len(body), "decode")
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            check(reference(i) in ins, "branch outside instruction map")
    return ins


def replay():
    stream = Path("artifacts/node/115/hl-node").open("rb")
    b = stream.read()
    check(sha(b) == NODE, "node digest")
    print("node115", NODE)
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    data = elf.get_section_by_name(".data.rel.ro")
    rela = elf.get_section_by_name(".rela.dyn")
    relative = {p: a for p, t, a in struct.iter_unpack("<QQq", rela.data()) if t == 8}
    inv = load("RE-002-node115-vendor-inventory/inventory.json")
    row = one(x for x in inv["vendored"] if x["directory"] == "crossbeam-epoch")
    prov = one(x for x in load("RE-002-build-provenance/provenance-115.json")["facts"]
               if x["key"] == "crate.z_vendor_dir" and x["value"]["dir"] == "crossbeam-epoch")
    paths = {b.index((ROOT + "/" + f).encode()): f for f in row["source_files"]}
    check(row["version_in_path"] is prov["value"]["version_in_path"] is None and
          len(paths) == prov["evidence"]["occurrences"] == b.count(b"z_vendor/crossbeam-epoch/") and
          b.index(b"z_vendor/crossbeam-epoch/") == int(prov["evidence"]["file_offset"], 16), "inventory")
    locations = {}
    for p, a in relative.items():
        if a in paths:
            off = p - data["sh_addr"] + data["sh_offset"]
            size, line, col = struct.unpack_from("<QII", b, off+8)
            check(size == len(ROOT)+1+len(paths[a]), "file length")
            locations[p] = (paths[a], size, line, col)
    print("RELATIVE locations", len(locations), sorted(set(locations.values())))
    with open("work/index/node-115-fde.tsv") as f:
        index = {int(r["start_va"], 16): (int(r["size"]), int(r["fde_va"], 16))
                 for r in csv.DictReader(f, delimiter="\t")}

    def body(start):
        size, fde = index[start]
        delta, length = struct.unpack_from("<iI", b, fde+8)
        check((fde+8+delta, length) == (start, size), "raw FDE")
        off = start - text["sh_addr"] + text["sh_offset"]
        return b[off:off+size]

    records = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}
    for a in (INIT, DEST, 0x168abe0, 0x1681e40, 0x1680cab):
        check(sha(body(a)) == records[a]["target_body_sha256"], "catalogue body")
    init = cfg(body(INIT), INIT)
    check(reference(init[0x26a0524]) == DEST and reference(init[0x26a052e]) == 0x64e0510
          and reference(init[0x26a04d9]) == 0x168ad30, "TLS registration")
    peer = reference(init[0x26a0560])
    check(locations[peer][0] == "src/internal.rs", "peer path")
    print("initializer", hex(INIT), "destroy", hex(DEST), "peer", hex(peer), locations[peer])
    abort = b"fatal runtime error: thread local panicked on drop, aborting\n"
    print("guard literal copies", b.count(abort))
    guards = list(a for a, (n, _) in index.items() if n == 37 and body(a)[:4] == bytes.fromhex("50488d35")
                and b.startswith(abort, a+8+struct.unpack_from("<i", body(a), 4)[0]))

    print("guard candidates", *map(hex, guards))

    def slot(a, name):
        check(name in records[a]["label"] and records[a]["raw_equal"], name)
        return one(p for p, v in relative.items() if v == a)

    targets = [slot(0x168abe0, "finalize"), peer, slot(0x1681e40, "panic_const_sub_overflow"),
               None, slot(0x1680cab, "panic_in_cleanup")]
    check(reference(init[0x26a0515]) == targets[0] and reference(init[0x26a0567]) == targets[2], "peer calls")
    print("fixed placements", [hex(v) if v else "guard trial" for v in targets])
    expected = body(DEST)
    names = ["8finalize", "", "panic_const_sub_overflow", "DtorUnwindGuard", "panic_in_cleanup"]
    matches = []
    with tempfile.TemporaryDirectory(dir="work") as d:
        tmp = Path(d).resolve()
        for obj, sec in build(tmp, *inputs(tmp)):
            raw = sec.data()
            fields = list(refs(obj, sec))
            check([(r[0], r[1]) for r in fields] == [(56,9),(65,2),(71,9),(78,4),(86,9)], "relocations")
            for (off, _, add, sym), name in zip(fields, names, strict=True):
                label = sym.name or obj.get_section(sym["st_shndx"]).name
                check(add == -4 and name in label, "relocation symbol " + label)

            def trials(target):
                for guard in guards:
                    linked = bytearray(raw)
                    for (off, _, add, _), dest in zip(fields, targets, strict=True):
                        struct.pack_into("<i", linked, off, (dest or guard) + add - (DEST+off))
                    if linked == target:
                        yield guard, linked

            guard, linked = one(trials(expected))
            check("abort_on_dtor_unwind" in records[guard]["label"], "guard catalogue")
            print("unique guard", hex(guard), "rejected", len(guards)-1)
            loc = location(obj, fields[1][3])
            print("object location", loc, "raw equal", sum(x == y for x,y in zip(raw, expected)),
                  "linked code equal", linked == expected, "location equal", loc == locations[peer][1:])
            check(linked == expected, "complete code")
            matches.append(loc == locations[peer][1:])
            if matches[-1]:
                print("linked", linked.hex(), sha(linked))
                ins = cfg(bytes(linked), DEST)
                check([reference(ins[DEST+i]) for i in (54,62,69,77,84)] == targets[:3] + [guard, targets[4]], "references")
                print("branches", [(hex(i.address), i.mnemonic, hex(reference(i))) for i in ins.values()
                                   if i.group(cs.CS_GRP_JUMP)])
                for off in (45, 56, 65, 71, 78, 86):
                    bad = bytearray(expected)
                    bad[off] ^= 1
                    check(not list(trials(bad)), "accepted damaged target")
                bad = bytearray(expected)
                bad[46] = 1
                try:
                    cfg(bytes(bad), DEST)
                except ValueError as e:
                    check(str(e) == "branch outside instruction map", "unexpected rejection")
                else:
                    raise ValueError("accepted branch into instruction")
                print("rejected six body mutations and invalid branch destination")
    check(matches == [True, False], "version differential")
    print("PASS")


if __name__ == "__main__":
    replay()
