"""Offline socket2 candidate discrimination. No linked program runs."""
import gzip
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / "RE-002-node115-public-rust-dependency-recovery"
prior = runpy.run_path(str(BASE / "verify.py"))
from compare_sources import Object, source_body
from keepalive_source115 import Image, TARGET_SHA, decoded, need, sha

RUST = ["rustc", "+1.95.0"]
PAIRS = prior["PAIRS"] + [("0.6.5", "0.2.191")]
# caller, sign branch, normal-path call, callee
SITES = [
    (0x2e6ba40, 0x2e6bfaf, 0x2e6bff2, 0x5c68520),
    (0x2e7db50, 0x2e7dbb3, 0x2e7dc70, 0x5c68610),
    (0x5ce0090, 0x5ce009e, 0x5ce00cb, 0x5cf2580),
]


def compile_pair(tmp, version, libc):
    if version == "0.6.5":
        lock = runpy.run_path(str(HERE.parent / "RE-012-node115-net-utils-offline-lock/vendor.py"))
        for name, v in [("socket2", version), ("libc", libc)]:
            row, = [r for r in lock["rows"]() if r["name"] == name and r["version"] == v]
            src = ROOT / "src/net-utils/vendor" / f"{name}-{v}"
            lock["check"](row, lock["read_tree"](src))
            print(name, v, "tree", row["tree_sha256"])
            shutil.copytree(src, tmp / name)
        # The standalone crate lock requests libc 0.2.172. Resolve only our local pair.
        (tmp / "socket2/Cargo.lock").unlink()
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "-j2", "--quiet",
                        "--release", "--features", "all", "--config",
                        'patch.crates-io.libc.path="../libc"', "--", "-Ccodegen-units=1",
                        "-Clink-dead-code=yes", "--emit=obj"], cwd=tmp / "socket2", check=True)
        deps = tmp / "socket2/target/release/deps"
        obj, = deps.glob("socket2-*.o")
        lib, = deps.glob("libsocket2-*.rlib")
    else:
        prev = prior["PREVIOUS"]
        meta = json.loads((prev / "source-provenance.json").read_text())
        data = (prev / "licensed-evidence.json.gz").read_bytes()
        need(sha(data) == meta["licensed_archive"]["sha256"], "archive")
        _, _, info = prior["build"](tmp, json.loads(gzip.decompress(data))["entries"],
                                    meta, version, libc)
        print(dict(sorted(info["archives"].items())))
        deps, obj, lib = tmp, tmp / "socket2.o", tmp / "libsocket2.rlib"
        cmd = info["compile_commands"][1]
        subprocess.run([s.replace("<scratch>", str(tmp)).replace("--emit=obj", "--emit=link")
                        for s in cmd[:-1]] + [str(lib)], cwd=tmp, check=True)
    subprocess.run(RUST + ["--edition=2021", "-O", "--crate-type=lib", "--emit=obj",
                           "-L", str(deps), "--extern", f"socket2={lib}", str(HERE / "probe.rs"),
                           "-o", "probe.o"], cwd=tmp, check=True)
    return obj.read_bytes(), (tmp / "probe.o").read_bytes()


def signature(path, msg, line, col):
    # Drop directory/version evidence entirely, retaining the source file.
    return Path(path.decode()).name, line, col, msg


def source_site(data, borrowed):
    obj = Object(data)
    names = obj.symbols(obj.names.index(".symtab"))
    key = "borrowed" if borrowed else "Socket$GT$11from_raw_fd17h"
    sym, = [s for s in names if key in s["name"] and s["info"] & 15 == 2]
    sec = sym["section"]
    code = obj.contents(sec)
    need(sym["value"] == 0 and len(code) == sym["size"], "whole FUNC")
    rel = obj.relas()
    msg, loc, call = [r for r in rel if r["owner"] == sec][-3:]
    pos = msg["offset"] - 3
    need([(r["kind"], r["offset"]-pos, r["addend"]) for r in (msg, loc, call)]
         == [(2, 3, -4), (2, 10, -4), (9, 21, -4)], "panic references")
    need(code[pos:] == block(code[pos+15], 0, 0, 0), "complete source panic sequence")
    rows = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(code, 0))
    branch, = [i for i in rows if i.mnemonic in ("js", "je")]
    dest = int(branch.op_str, 0)
    need(dest == pos or code[dest:pos] == b'\x50', "branch to panic")
    test = rows[rows.index(branch)-1]

    def read(r, n):
        start = r["symbol"]["value"] + r["addend"] + (4 if r["kind"] == 2 else 0)
        buf = obj.contents(r["symbol"]["section"])
        need(0 <= start <= len(buf)-n, "relocation range")
        return buf[start:start+n]

    _, n, line, col = struct.unpack("<QQII", read(loc, 24))
    path, = [r for r in rel if r["owner"] == loc["symbol"]["section"] and
             r["offset"] == loc["symbol"]["value"] and r["kind"] == 1]
    sig = signature(read(path, n), read(msg, code[pos+15]), line, col)
    print(key, test.mnemonic, test.op_str, branch.mnemonic, sig, call["symbol"]["name"])
    return sig


def block(n, msg, loc, got):
    return struct.pack("<3si3siBI2si", b'\x48\x8d\x3d', msg, b'\x48\x8d\x15', loc,
                       0xbe, n, b'\xff\x15', got)


def target_site(im, start, js, call, target):
    bounds = im.fde_of(js)
    need(bounds[0] == start, "caller FDE")
    rows = decoded(im, *bounds)
    ins = {i.address: i for i in rows}
    need(ins[js].mnemonic == "js" and rows[rows.index(ins[js])-1].mnemonic == "test",
         "sign guard")
    need(ins[call].mnemonic == "call" and ins[call].operands[0].imm == target
         and im.fde_of(target)[0] == target, "direct call to FDE")
    # A concrete fall-through CFG path, conditional jumps take their false edge.
    path = rows[rows.index(ins[js])+1:rows.index(ins[call])]
    need(path and all(i.mnemonic not in ("jmp", "ret", "ud2") for i in path), "fallthrough")
    pc = ins[js].operands[0].imm
    need(pc in ins, "cold block")
    raw = im.read(pc, 25)
    _, a, _, b, _, n, _, c = struct.unpack("<3si3siBI2si", raw)
    need(raw == block(n, a, b, c), "target panic sequence")
    msg, loc, got = pc+7+a, pc+14+b, pc+25+c
    size, line, col = struct.unpack("<QII", im.read(loc+8, 16))
    file = im.read(im.relative[loc], size)
    need(b"/z_vendor/socket2" in file, "vendor")
    print(f"FDE {start:#x}..{bounds[1]:#x} js {js:#x}->{pc:#x} "
          f"normal {call:#x}->{target:#x} msg {msg:#x} loc {loc:#x} "
          f"slot {got:#x}->{im.relative[got]:#x}", file.decode(), line, col, im.read(msg,n))
    return signature(file, im.read(msg, n), line, col), loc


def census(im, raw, fields, imports):
    # Every exact placement must preserve all bytes before the first relocation.
    va, text = im.text_bytes()
    prefix = raw[:min(r["offset"] for r in fields)]
    slots = {name: int(r["slot"], 16) for name, r in imports.items()}
    count, hits = 0, []
    off = text.find(prefix)
    while off >= 0:
        count += 1
        addr = va + off
        if prior["apply_got"](raw, addr, fields, slots) == text[off:off+len(raw)]:
            need(im.fde_of(addr) == (addr, addr+len(raw)), "complete placed FDE")
            decoded(im, addr, addr+len(raw))
            hits.append(addr)
        off = text.find(prefix, off+1)
    print(".text", len(text), "prefix", len(prefix), "candidates", count,
          "exact", [hex(a) for a in hits])
    need(hits == sorted(prior["CALLERS"]), "placement census")


def main():
    version = subprocess.check_output(RUST + ["-vV"], text=True)
    need("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    need(sha(data) == TARGET_SHA, "node")
    print(TARGET_SHA, version.splitlines()[0], "capstone", cs.__version__)
    im = Image(data)
    sites = [target_site(im, *s) for s in SITES]
    candidates = {}
    for v, libc in PAIRS:
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
            obj, probe = compile_pair(Path(d), v, libc)
        raw, entry = source_body(obj)
        results, imports, placed = prior["compare"](im, raw, entry)
        need(placed == (BASE / "placed.bin").read_bytes(), "prior placed image")
        print(v, libc, "raw", sha(raw), "slots", {k:r["slot"] for k,r in imports.items()})
        for r in results:
            print(r["start"], r["raw_equal_bytes"], "->", r["linked_equal_bytes"], r["linked_sha256"])
        census(im, raw, entry["relocations"], imports)
        candidates[v] = [source_site(probe, True), source_site(obj, False)]
    for (sig, _), expected in zip(sites, ["0.5.7", "0.4.10", "0.6.5"], strict=True):
        hits = [v for v, pair in candidates.items() if sig in pair]
        print("match", sig, hits)
        need(hits == [expected], "site discrimination")
    # Repoint the client line to the neighboring release in a copy of the ELF.
    bad = bytearray(data)
    struct.pack_into("<I", bad, im.offset(sites[1][1]+16), 106)
    changed, _ = target_site(Image(bytes(bad)), *SITES[1])
    need(changed not in candidates["0.4.10"] and changed in candidates["0.5.7"],
         "corrupt client line must change assignment")
    print("CONTROL rejected 0.4.10 after line 105 -> 106")


if __name__ == "__main__":
    main()
