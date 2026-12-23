"""RE-002 #11387. Run from repository root with python3 -B. No ELF execution."""
import bisect
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import parse_cie

P = Path(__file__).resolve().parent
WORK = Path("work/i11387-pair-a").resolve()
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLE = P.parent / "RE-002-i11387-crate-version-table/table.json"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
FLAGS = ["rustc", "--target=x86_64-unknown-linux-gnu", "--crate-type=lib",
         "-O", "-Coverflow-checks=yes", "-Ccodegen-units=1", "--cap-lints=allow"]
# Inclusive lines of src/nodes/rlp.rs: declaration, impl through from_raw, as_slice.
LINES = {"0.9.4": [(3, 11), (49, 58), (94, 97)],
         "0.9.5": [(3, 12), (74, 90), (133, 137)]}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(tmp, crates):
    cache = Path(os.getenv("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    inputs, objects = {}, {}

    def unpack(crate, version):
        name = f"{crate}-{version}"
        path = next(cache.glob(f"index.crates.io-*/{name}.crate"))
        ref = crates[crate]["version_provenance"][version]
        check(sha(path.read_bytes()) == ref["archive_sha256"], name)
        with tarfile.open(path) as tf:
            tf.extractall(tmp, filter="data")
        root = tmp / name
        check(json.loads((root / ".cargo_vcs_info.json").read_text())["git"]["sha1"]
              == ref["vcs_sha1"], "VCS")
        inputs[name] = ref
        return root

    def rustc(*args):
        subprocess.run(FLAGS + list(args), cwd=tmp, check=True,
                       env=dict(os.environ, TMPDIR=str(tmp), RUSTC_WORKER_THREADS="1"))

    (tmp / "probe.rs").write_bytes((P / "probe.rs").read_bytes())
    for version, ranges in LINES.items():
        src = unpack("alloy-trie", version) / "src"
        lines = (src / "nodes/rlp.rs").read_bytes().splitlines(True)
        code = b"".join(b"".join(lines[a-1:b]) for a, b in ranges) + b"}\n"
        (tmp / "layout.rs").write_bytes(code)
        hb = (src / "hash_builder/mod.rs").read_bytes()
        check(all(s in hb for s in [b"stack: Vec<RlpNode>", b"self.stack.last()",
                                     b"self.stack.push(RlpNode::word_rlp(hash))"]), "stack owner")
        for av in (["0.7.4", "0.7.8", "0.7.9"] if version == "0.9.4" else [None]):
            extern = []
            if av:
                lib = unpack("arrayvec", av)
                rustc("--edition=2018", "--crate-name=arrayvec", f"{lib.name}/src/lib.rs",
                      "-o", "libarrayvec.rlib")
                extern = ["--extern", "arrayvec=libarrayvec.rlib"]
            rustc("--edition=2024", "--emit=obj", "probe.rs", "-o", "probe.o", *extern)
            obj = (tmp / "probe.o").read_bytes()
            secs = sections(obj)
            check(not any(s["name"].startswith(".rela.text") for s in secs), "probe relocation")
            bodies = {s["name"][6:]: obj[s["offset"]:s["offset"]+s["size"]].hex()
                      for s in secs if s["name"].startswith(".text.")}
            objects[version + (f"+arrayvec-{av}" if av else "")] = dict(
                layout_sha256=sha(code), builder_sha256=sha(hb), object_sha256=sha(obj), text=bodies)
    return dict(inputs=inputs, objects=objects)


def fields(read, write):
    # Recover the same four facts in both the target and compiler code, independent of registers.
    (cmp,) = (i for i in MD.disasm(read, 0) if i.mnemonic == "cmp")
    length, limit = cmp.operands
    check(length.type == capstone.CS_OP_MEM and limit.imm == 33, "last length")
    stores, header = [], bytearray()
    for ins in MD.disasm(write, 0):
        if not ins.mnemonic.startswith("mov"):
            continue
        dst, src = ins.operands
        if dst.type != capstone.CS_OP_MEM:
            continue
        if src.type == capstone.CS_OP_IMM:
            check(dst.mem.disp == len(header), "header offset")
            header.extend(src.imm.to_bytes(dst.size, "little"))
        else:
            stores.append((dst.mem.disp, dst.size))
    check(header == (33).to_bytes(length.size, "little") + b"\xa0", "push")
    payload = len(header)
    check(stores == [(payload, 16), (payload+16, 16)], "word stores")
    return [-length.mem.disp, length.size, payload]


def probe_layout(o):
    t = {k: bytes.fromhex(v) for k, v in o["text"].items()}
    layout = t["layout"]
    check(layout[:2] == b"\x48\xb8" and layout[10:] == b"\xc3", "layout return")
    size, align = struct.unpack_from("<II", layout, 2)
    stride, width, offset = fields(t["last_full"], t["store"])
    load, ptr, ret = MD.disasm(t["view"], 0)
    check(size == stride and load.operands[1].size == width and
          ptr.mnemonic == "lea" and ptr.operands[1].mem.disp+1 == offset, "probe view")
    return [size, align, width, offset]


def frame(elf, va, size):
    # #115 .eh_frame_hdr and .eh_frame both have VA == file offset.
    h = 0xb9ea40
    check(elf[h:h+4].hex() == "011b033b", "header encoding")
    starts = range(struct.unpack_from("<I", elf, h+8)[0])
    i = bisect.bisect_left(starts, va, key=lambda j: h+struct.unpack_from("<i", elf, h+12+8*j)[0])
    start, ptr = struct.unpack_from("<ii", elf, h+12+8*i)
    fde = h + ptr
    length, delta, disp, extent = struct.unpack_from("<IIii", elf, fde)
    cie = fde + 4 - delta
    end = cie + 4 + struct.unpack_from("<I", elf, cie)[0]
    check(0xca6ed8 <= cie < end <= fde < fde+4+length <= 0x1418254 and length >= 12, "frame bounds")
    check(parse_cie(elf, cie, cie+8, end, 0, 0)["fde_encoding"] == 0x1b, "CIE")
    check(h+start == va == fde+8+disp and extent == size, "FDE mismatch")
    body = elf[va-4096:va-4096+size]
    ins = {a:n for a,n,_,_ in MD.disasm_lite(body, va)}
    check(sum(ins.values()) == size, "partial decode")
    return dict(start=hex(va), size=size, sha256=sha(body), cie=hex(cie), fde=hex(fde),
                header=elf[fde:fde+16].hex(), instructions=len(ins)), ins


def registry(elf):
    rows = []
    for name in ("dep-alloy-trie-root", "dep-vendored-alloy-block-roots"):
        shard = Path(f"research/byte-windows/{name}.json")
        for w in json.loads(shard.read_bytes())["windows"]:
            start, end = w["start"], w["end"]
            body = elf[start-4096:end-4096]
            src, rel = w["source"], w["relocations"]
            code = Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+len(body)]
            check(sha(body) == w["target_body_sha256"] and sha(code) == src["body_sha256"]
                  and len(code) == len(body) and w["target"] == "node115", "registry")
            data = json.loads(Path(rel["path"]).read_bytes())
            check(data["target_sha256"] == SHA, "reference identity")
            for k in rel["pointer"]:
                data = data[k]
            mask = {i for r in data for i in range(r["offset"], r["offset"]+r["width"])}
            diff = {i for i, (a,b) in enumerate(zip(body, code)) if a != b}
            check(diff <= mask and all(r["width"] == 4 for r in data)
                  and len(mask) == 4*len(data) and max(mask) < len(body), "relocations")
            rows.append(dict(id=w["id"], va=hex(start), size=len(body), source=sha(code),
                             raw_equal=len(body)-len(diff), fixed_equal=len(body)-len(mask),
                             relocations=rel, fields=len(data)))
    return rows


def call(site, data, callee):
    check(data[0] == 0xe8 and site+5+struct.unpack("<i", data[1:])[0] == callee, "call edge")
    return [hex(site), data.hex(), hex(callee)]


def location(elf, site, lea, relocation):
    check(lea[:3].hex() == "488d05", "Location lea")
    slot = site + 7 + struct.unpack("<i", lea[3:])[0]
    p, kind, path = struct.unpack("<QQq", relocation)
    check((p, kind, path) == (slot, 8, 0x446886), "Location relocation")
    desc = elf[slot-8192:slot-8192+24]
    check(struct.unpack("<QQII", desc) == (0, 72, 259, 29) and
          elf[path+29:path+72] == b"z_vendor/alloy-trie/src/hash_builder/mod.rs", "Location")
    return dict(lea=[hex(site), lea.hex()], slot=[hex(slot), desc.hex()], rela=relocation.hex(),
                path=hex(path), suffix=elf[path+29:path+72].decode(), line=259, column=29)


def target_layout(read, write):
    check(read[:11].hex() == "4889ca48c1e205488d0c4a" and
          write[:11].hex() == "4889d948c1e105488d0c59", "stack index")
    stride, width, offset = fields(read, write)
    check(stride == (1 << read[6]) + 2 == offset+32, "stride")
    return [stride, width, offset]


def inspect(elf):
    frames, pairs, edges, rejected = [], [], [], []

    def reject(reason, fn, *args):
        try:
            fn(*args)
        except ValueError as e:
            if str(e) == reason:
                rejected.append(reason)
                return
            raise
        raise ValueError("control accepted: " + reason)

    def at(va, n):
        return elf[va-4096:va-4096+n]

    for va, size in [(0x14554b0, 100), (0x1455520, 233)]:
        frames.append(frame(elf, va, size)[0])
    alloc_rela = elf[0x1352a0:0x1352b8]
    slot, kind, target = struct.unpack("<QQq", alloc_rela)
    check((slot, kind, target) == (0x64df7b8, 8, 0x14554b0), "growth binding")
    args, mul = at(0x14554d6, 15), at(0x1455528, 15)
    check(args.hex() == "41b80100000041b9220000004c89f1" and
          mul.hex() == "4c89c84d89c74989d04889fb48f7e1", "growth operands")
    edges.append(call(0x14554e5, at(0x14554e5, 5), 0x1455520))
    growth = dict(rela=["0x1352a0", alloc_rela.hex()], args=["0x14554d6", args.hex()],
                  mul=["0x1455528", mul.hex()])
    for va, size, site in [(0x43140f0, 999, 0x4314419), (0x43144e0, 3482, 0x4315161)]:
        f, ins = frame(elf, va, size)
        frames.append(f)
        edges.append(call(site, at(site, ins[site]), 0x430d830))
    for root, rela in [(0x430d830, 0xb3280), (0x141fdb0, 0x8088),
                       (0x1441a60, 0x9cf0), (0x5bc6ba0, 0xf5a00)]:
        primary = root == 0x430d830
        update = root + 0x160
        f, ri = frame(elf, root, 342 if primary else 340)
        g, ui = frame(elf, update, 25942 if primary else 21668)
        frames.extend([f, g])
        site = root + 59
        edge = at(site, ri[site])
        edges.append(call(site, edge, update))
        lea = update + (0xef if primary else 0xb8)
        reloc = elf[rela:rela+24]
        loc = location(elf, lea, at(lea, ui[lea]), reloc)
        read = root + (0x6d if primary else 0x6e)
        write = update + (0x1208 if primary else 0x11a8)
        check(read in ri and read+11 in ri and write in ui and write+11 in ui, "instruction start")
        r, w = at(read, 16), at(write, 50)
        # Capacity branch skips precisely the indirect grow call and rejoins before the write.
        slow = write-14
        got = at(slow, ui[slow])
        check(at(slow-10, 2) == b"\x75\x0e" and got[:2] == b"\xff\x15" and
              slow+6+struct.unpack("<i", got[2:])[0] == slot, "grow call")
        stride, width, offset = target_layout(r, w)
        check(stride == args[8], "allocation size")
        layout = [stride, args[2], width, offset]
        pairs.append(dict(root=hex(root), update=hex(update), read=[hex(read), r.hex()],
                          write=[hex(write), w.hex()], layout=layout, rela_va=hex(rela), location=loc,
                          grow=[hex(slow), got.hex()]))
        if primary:
            reject("FDE mismatch", frame, elf, root, 343)
            reject("call edge", call, site, edge, update+1)
            reject("Location relocation", location, elf, lea, at(lea, 7), reloc[:-1]+b"\x01")
            reject("stack index", target_layout, r[:6]+b"\x04"+r[7:], w)
            reject("last length", target_layout, r[:-1]+b"\x20", w)
            reject("push", target_layout, r, w[:16]+b"\x81"+w[17:])
            reject("word stores", target_layout, r, w[:40]+b"\x05"+w[41:])
    return dict(frames=frames, pairs=pairs, calls=edges, controls=rejected,
                growth=growth, registered=registry(elf))


def main():
    check(sys.argv[1:] in ([], ["--emit"], ["--replay"]), "usage: verify.py [--emit|--replay]")
    with NODE.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as elf:
        check(sha(elf) == SHA, "node digest")
        evidence = inspect(elf)
    table = json.loads(TABLE.read_bytes())
    crates = {r["crate"]: r for r in table["rows"] if r["crate"] in ("alloy-trie", "arrayvec")}
    row = crates["alloy-trie"]
    check(table["target_sha256"] == SHA and row["status"] == "range" and
          row["versions"] == [f"0.9.{v}" for v in range(3, 9)], "version table")
    output = P / "records.json"
    if "--replay" in sys.argv:
        probes = json.loads(output.read_bytes())["probes"]
    else:
        check("rustc 1.95.0 (59807616e " in subprocess.check_output(["rustc", "-V"], text=True),
              "rustc 1.95.0 required")
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK) as a, tempfile.TemporaryDirectory(dir=WORK) as b:
            probes = build(Path(a), crates)
            check(probes == build(Path(b), crates), "different fresh builds")
    scores = {}
    for name, obj in probes["objects"].items():
        layout = probe_layout(obj)
        n = sum(layout == pair["layout"] for pair in evidence["pairs"])
        scores[name] = dict(layout=layout, consistent=n, tested=len(evidence["pairs"]))
    check(len(scores) == 4 and [k for k,v in scores.items() if v["consistent"]] == ["0.9.5"]
          and scores["0.9.5"]["consistent"] == 4, "version discrimination")
    result = dict(target_sha256=SHA, table_sha256=sha(TABLE.read_bytes()), candidates=row["versions"],
                  probes=probes, target=evidence, scores=scores)
    raw = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if "--emit" in sys.argv:
        print(raw, end="")
        return
    check(output.read_bytes() == raw.encode(), "record drift")
    print("RE-002 #11387 pair-a node #115", SHA)
    print("retained probes" if "--replay" in sys.argv else "two fresh builds per variant agree")
    print("stride, alignment, length bytes, word offset / compatible pairs")
    for name, score in scores.items():
        print(name, score["layout"], f'{score["consistent"]}/{score["tested"]}')
    print(len(evidence["frames"]), "FDEs,", len(evidence["calls"]), "direct edges, 4 calls to one growth slot")
    for r in evidence["registered"]:
        print(r["va"], r["size"], "bytes,", r["raw_equal"], "raw,", r["fixed_equal"], "fixed equal")
    print("rejected:", ", ".join(evidence["controls"]))
    print("records match", sha(raw.encode()))


if __name__ == "__main__":
    main()
