"""Verify the archive forwarding projection and join the three RocksDB stores."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
PACKETS = ROOT/"research/work-items"
WINDOW_PREFIX = "node115-storage-archive-forward-"


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, PACKETS/path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


route = module("event", "RE-004-event-route-115/check.py")
probe = module("rayon", "RE-009-i3910-checkpoint-rayon/census.py")
from check import SHA, require, sha, word
from visitor import read, data

# kind, table offset, forward call, store, size, register, encoder, create, put, discard, submit
TABLES = [
    (21, 0, 0x5b57973, 0x57c5120, 1967, "r14", 0x5b57740, 0x57c5141, 0x57c5585, 0x57c5629, 0x57c573d),
    (22, 248, 0x5b57909, 0x57c49f0, 1840, "r14", 0x57d00b0, 0x57c4a11, 0x57c4e34, 0x57c4eda, 0x57c4fc2),
    (23, 496, 0x5b579af, 0x5828a30, 1355, "r15", 0x5af60d0, 0x5828a5d, 0x5828d8b, 0x5828e26, 0x5828e9a),
]
GROUP, WRITE = 0x5b57a00, 0x58287c0
FFI = {0x64e7390: 0x5d34a00, 0x64e7398: 0x5d34a50, 0x64e6f80: 0x5d3a910,
       0x64e6f70: 0x5d34d60, 0x64e6f78: 0x5d34410, 0x64e6f88: 0x5d34da0}


def checked_projection(folder):
    old = json.loads((route.HERE/"forward.json").read_bytes())
    require(old["target_sha256"] == SHA and sha(data) == route.c.DIGEST, "target")
    ref = old["support"]
    by_va = {x["start"]: x for x in route.c.fde_extents(data)[1] if x["section"] == ".text"}
    rec, raw = route.qualify(folder, route.FORWARD, 406, 366, route.HANDOFF, 1,
                             ref["lsda"], read, data, by_va, {})
    drift = {}
    for a, b in zip(ref["relocations"], rec["relocations"], strict=True):
        if a != b:
            require({**a, "symbol": b["symbol"]} == b and
                    re.sub("17h[0-9a-f]{16}E$", "", a["symbol"]) ==
                    re.sub("17h[0-9a-f]{16}E$", "", b["symbol"]), "symbol identity")
            drift[a["offset"]] = a["symbol"]
    require(json.loads(json.dumps({**rec, "relocations": ref["relocations"]})) == ref, "projection drift")
    print("prior comparison agrees apart from symbol suffixes at offsets", sorted(drift))
    rec["prior_symbols"] = drift
    for slot, dest in [(0x64e0990, 0x1629690), (0x64df4c0, 0x1680cab), (0x64df508, "memcpy")]:
        require(probe.dyn[slot] == ("glob" if isinstance(dest, str) else "relative", dest), "GOT")
    require(probe.resume == 0x63f0a50, "resume")
    return rec, raw, by_va


def indexed(addr, size, log):
    probe.SIZE[addr] = size
    fde, body = probe.target(addr)
    ins = {i.address: i for i in probe.md.disasm(body, addr)}
    require(sum(i.size for i in ins.values()) == size, "decode")
    log[hex(addr)] = dict(size=size, sha256=sha(body), fde=fde.hex(), sites={})
    return ins, log[hex(addr)]["sites"]


def site(view, pc, expected):
    ins, log = view
    i = ins[pc]
    require(i.mnemonic+" "+i.op_str == expected, hex(pc))
    log[hex(pc)] = [i.bytes.hex(), expected]


def call(view, pc, target):
    if target not in FFI:
        site(view, pc, f"call {target:#x}")
        return
    ins, log = view
    i = ins[pc]
    require(i.bytes[:2] == b"\xff\x15" and pc+6+word(i.bytes, 2) == target and
            probe.dyn[target] == ("relative", FFI[target]), "FFI")
    log[hex(pc)] = [i.bytes.hex(), hex(target), hex(FFI[target])]


def ownership(by_va):
    evidence = {}
    caller = next(x for x in by_va.values() if x["start"] <= 0x51d04e1 < x["end"])
    outer = indexed(caller["start"], caller["end"]-caller["start"], evidence)
    site(outer, 0x51d04d1, "lea rdi, [rsp + 0x288]")
    site(outer, 0x51d04d9, "mov esi, 0x17")
    call(outer, 0x51d04e1, 0x57c5cf0)
    site(outer, 0x51d04ee, "lea rdx, [rsp + 0x288]")
    call(outer, 0x51d04f9, GROUP)
    group = indexed(GROUP, 326, evidence)
    for pc, term in [(0x5b57a0d, "mov rbx, rdx"), (0x5b57a13, "mov r14, rdi"),
                     (0x5b57a16, "lea rdi, [rsp + 0xb0]"), (0x5b57a1e, "mov esi, 0x15"),
                     (0x5b57a2b, "lea rdi, [rsp + 0x1a8]"), (0x5b57a33, "mov esi, 0x16"),
                     (0x5b57a89, "lea rdi, [r14 + 0x2e8]"), (0x5b57a9a, "mov edx, 0xb0"),
                     (0x5b57aa2, "lea rsi, [rsp + 0xb0]"), (0x5b57aaf, "mov rdi, r14"),
                     (0x5b57ab5, "lea rdi, [r14 + 0xf8]"), (0x5b57abc, "lea rsi, [rsp + 0x1a8]"),
                     (0x5b57acc, "mov rdi, r14"), (0x5b57acf, "add rdi, 0x1f0"),
                     (0x5b57adb, "mov rsi, rbx")]:
        site(group, pc, term)
    call(group, 0x5b57a26, 0x57c58d0)
    call(group, 0x5b57a3b, 0x57c6110)
    mov = group[0][0x5b57a93]
    require(mov.bytes[:3] == b"\x4c\x8b\x3d" and mov.address+7+word(mov.bytes,3) == 0x64df508, "memcpy")
    for pc in [0x5b57aaa, 0x5b57ac4, 0x5b57ad6]:
        site(group, pc, "mov edx, 0xf8")
    for pc in [0x5b57a9f, 0x5b57ab2, 0x5b57ac9, 0x5b57ade]:
        site(group, pc, "call r15")
    forward = indexed(route.FORWARD, 406, evidence)
    site(forward, 0x5b57874, "mov r14, rdi")
    site(forward, 0x5b57879, "cmp rax, qword ptr [rdi + 0x2e8]")
    site(forward, 0x5b578be, "mov rax, qword ptr [rbx + 0x220]")
    offsets = {0: (0x5b5796d, "mov rdi, r14"), 248: (0x5b578f3, "lea rdi, [r14 + 0xf8]"),
               496: (0x5b5798b, "add r14, 0x1f0")}
    for kind, offset, pc, addr, size, reg, encoder, create, put, discard, submit in TABLES:
        site(forward, *offsets[offset])
        call(forward, pc, addr)
        store = indexed(addr, size, evidence)
        ins = list(store[0].values())
        for at, slot in [(create, 0x64e7390), (put, 0x64e7398), (discard, 0x64e6f80), (submit, WRITE)]:
            call(store, at, slot)
        j, = [j for j, i in enumerate(ins) if i.address == submit]
        site(store, ins[j-4].address, f"mov rsi, qword ptr [{reg} + 0x38]")
        site(store, ins[j-3].address, "add rsi, 0x10")
        enc = [i.address for i in ins if i.mnemonic == "call" and i.op_str == hex(encoder)]
        require(len(enc) == 2, "encoder pair")
        for at in enc:
            call(store, at, encoder)
        mode, post = [i.address for i in ins if i.op_str == f"eax, byte ptr [{reg} + 0x40]"]
        site(store, mode, f"movzx eax, byte ptr [{reg} + 0x40]")
        site(store, mode+5, "cmp eax, 0x17")
        site(store, post, f"movzx eax, byte ptr [{reg} + 0x40]")
        mask, = [i for i in ins if i.op_str == "ecx, 0x1c800000"]
        site(store, mask.address, "mov ecx, 0x1c800000")
        site(store, mask.address+5, "bt ecx, eax")
        split, = [i for i in ins if mode < i.address < enc[0] and i.mnemonic == "jae"]
        site(store, split.address, f"jae {mask.address:#x}")
        site(store, mask.address+8, f"jae {split.address+split.size:#x}")
        for idx, value in enumerate(["0x400", "0x1000400"]):
            init, = [i for i in ins if i.mnemonic == "mov" and i.op_str.startswith("dword ptr [rsp")
                     and i.op_str.endswith(", "+value)]
            require((mode if idx == 0 else mask.address) < init.address < enc[idx], "serializer order")
            site(store, init.address, "mov "+init.op_str)
        first, = [i for i in ins if i.op_str == "ecx, 0x1fffe5"]
        second, = [i for i in ins if i.op_str == "ecx, 0x1fe00000"]
        site(store, first.address, "mov ecx, 0x1fffe5")
        site(store, first.address+5, "bt ecx, eax")
        site(store, first.address+8, f"jae {second.address:#x}")
        pos = ins.index(second)
        ptr = "rdx" if kind == 22 else "rbp"
        submit_block = ins[j-4].address
        update = {21: 0x57c5711, 22: 0x57c4f96, 23: 0x5828e31}[kind]
        for n, term in enumerate(["mov ecx, 0x1fe00000", "bt ecx, eax", None,
                                  f"test {ptr}, {ptr}", f"je {submit_block:#x}",
                                  f"mov rax, qword ptr [{ptr}]", "cmp rax, 2", f"je {update:#x}",
                                  "cmp eax, 1", f"je {submit_block:#x}"]):
            if term:
                site(store, ins[pos+n].address, term)
        require(ins[pos+2].mnemonic == "jae" and ins[pos+11].address == discard, "discard path")
        require((0x1fffe5 >> kind) & 1 == 0 and (0x1fe00000 >> kind) & 1 == 1, "group")
        for boundary in (pc, put, submit):
            view = forward if boundary == pc else store
            original = view[0][boundary]
            corrupt = bytearray(original.bytes)
            corrupt[-1] ^= 1
            mutated, = probe.md.disasm(bytes(corrupt), boundary)
            try:
                call(({boundary: mutated}, {}), boundary,
                     addr if boundary == pc else 0x64e7398 if boundary == put else WRITE)
            except ValueError:
                pass
            else:
                raise ValueError("redirect accepted")
        require(create < mode < enc[0] < put < post < discard < submit, "order")
        print(kind, hex(offset), hex(addr), "encoder", [hex(x) for x in enc], "put", hex(put), "write", hex(submit))
        if kind == 23:
            site(store, 0x5828a47, "mov rbx, qword ptr [rsi + 0x220]")
            site(store, 0x5828b75, "mov rdx, rbx")
            call(store, 0x5828b78, 0x57c48f0)
    common = indexed(WRITE, 373, evidence)
    for pc, slot in [(0x58287d7, 0x64e6f70), (0x5828802, 0x64e6f78),
                     (0x58288be, 0x64e6f80), (0x58288c7, 0x64e6f88)]:
        call(common, pc, slot)
    site(common, 0x58287e9, "mov rdi, qword ptr [r12 + 0x30]")
    print("9 redirected calls rejected")
    return evidence


def write_helper(build):
    # A distinct 370-byte RocksDB instance supplies the linked destinations.
    batch = module("batch", "RE-009-i3910-account-batch/census.py")
    folder = build/"1"
    token = "DBWithThreadModeInner$GT$5write17h"
    name, eh = probe.lookup(folder, token, True)
    raw, refs, src, lsda = batch.elf.function(folder, name)
    target_fde, body = probe.target(WRITE)
    unwind = batch.check_unwind(folder, name, eh, WRITE, probe.dyn)
    require(len(raw) == len(body) == 373 and src[12:17] == target_fde[12:17] and
            src[16] == 4 and src[21:] == target_fde[21:] + bytes(4), "write CFI")
    require(len(lsda) == 28 and read(unwind["lsda_va"], 28) == lsda and
            read(unwind["lsda_va"]+1, 28) != lsda, "write LSDA")
    placed = bytearray(raw)
    windows = {w["start"]: w for w in batch.prior.load_registry(ROOT)["windows"]}
    fields, masked = [], set()
    for (off, (sym, kind, add)), (peer, label, k, a, dest) in zip(
            sorted(refs.items()), batch.peers(batch.WRITE), strict=True):
        require((kind, add) == (k, a) and add == -4 and batch.stable(sym) == label
                and raw[off:off+4] == bytes(4), "sibling field")
        field = dict(offset=off, width=4, kind=kind, symbol=sym, addend=add,
                     witness_offset=peer, destination=hex(dest))
        if kind == 9:
            mode, child = probe.dyn[dest]
            if mode == "relative":
                w = windows[child]
                require(sha(read(child, w["end"]-child)) == w["target_body_sha256"], "child")
                if sym.startswith("rocksdb_"):
                    require(sym in w["label"], "C function")
                field["child"] = hex(child)
            else:
                require((mode, child) == ("glob", sym), "libc")
        elif kind == 4:
            require(sym == "_Unwind_Resume" and dest == probe.resume and raw[off-1] == 232, "resume")
        else:
            require(kind == 2, "PC32")
            buf, path = probe.lookup(folder, sym, False)
            if path is None:
                require(buf == b"Could not create RocksDB write options" == read(dest, len(buf)), "message")
            else:
                require(path.endswith(b"rocksdb-0.21.0/src/db_options.rs") and
                        buf == struct.pack("<QQII", 0, len(path), 3195, 9), "source Location")
                how, va = probe.dyn[dest]
                require(how == "relative" and read(dest, 24) == struct.pack("<QQII", 0, 63, 3195, 9)
                        and read(va, 63).endswith(b"z_vendor/rocksdb/src/db_options.rs"), "Location")
                field["location"] = [hex(va), 3195, 9]
        struct.pack_into("<i", placed, off, dest+add-WRITE-off)
        masked.update(range(off, off+4))
        fields.append(field)
    require(len(fields) == 18 and len(masked) == 72 and placed == body, "placed")
    require(placed != read(WRITE+1, 373) and placed[:-1] != body, "boundary")
    for i in range(len(raw)):
        damaged = placed.copy()
        damaged[i] ^= 1
        require(damaged != body, "flip")
    for off in refs:
        damaged = placed.copy()
        struct.pack_into("<i", damaged, off, word(damaged, off)+1)
        require(damaged != body, "redirect")
    hits = [va for va, pos in probe.frames.items() if word(read(pos, 16), 12) == len(raw)
            and all(i in masked or a == b for i, (a, b) in enumerate(zip(raw, read(va, len(raw)))))]
    require(hits == [WRITE], "twin")
    alt_name, _ = probe.lookup(build/"16", token, True)
    alt, alt_refs, _, _ = batch.elf.function(build/"16", alt_name)
    require(len(alt) == 370, "CGU control")
    equal = sum(a == b for a, b in zip(body, raw))
    print(hex(WRITE), "DBCommon::write", equal, "/ 373 raw, 301/301 outside 18 RELA, 373 placed")
    print("unique, 373 flips, 18 redirects, CFI, CIE, 28 LSDA bytes, control", len(alt))
    return dict(start=WRITE, end=WRITE+373, source_offset=406, source_body_sha256=sha(placed),
                target_body_sha256=sha(body), symbol=name, object_hex=raw.hex(), raw_equal=equal,
                witness=0x2a0e680, bindings=fields, unwind=unwind, target_fde=target_fde.hex(),
                source_fde=src.hex(), control=dict(raw=alt.hex(), fields=alt_refs)), bytes(placed)


def main(args):
    require(__debug__, "requires assertions in upstream comparator")
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    record, raw, by_va = checked_projection(args.build)
    evidence = ownership(by_va)
    db, helper = write_helper(args.db)
    doc = dict(target_sha256=SHA, records=[record, db], evidence=evidence)
    for file, buf in [("bodies.bin", raw+helper), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if args.write:
            (HERE/file).write_bytes(buf)
        require((HERE/file).read_bytes() == buf, file)
    if args.register:
        register_storage()


def build_delta(records, bodies_sha, census_sha):
    prefix = HERE.relative_to(ROOT).as_posix()
    b, c = prefix+"/bodies.bin", prefix+"/census.json"
    windows = []
    for r in records:
        start, end = r['start'], r['end']
        label = 'Archive block and receipt forwarding to three storage tables'
        windows.append(dict(id=WINDOW_PREFIX+format(start, "x"), label=label,
                            component="storage", target="node115",
                            start=start, end=end, evidence=c, target_body_sha256=r["target_body_sha256"],
                            source_kind="rustc 1.95.0 ThinLTO event route forward.rs",
                            boundary_basis="Complete ELF FDE, STT_FUNC, xrefs, CIE and CFI",
                            source=dict(path=b, encoding="binary", offset=r["source_offset"],
                                        length=end-start, body_sha256=r["source_body_sha256"]),
                            relocations=dict(path=c, pointer=["records",len(windows),"relocations"])))
        if start == WRITE:
            windows[-1].pop("relocations")
            windows[-1].update(dependency="vendored-crates", label="rocksdb 0.21.0 archive DBCommon::write",
                               source_kind="rustc 1.95.0 published crate with sibling-placed RELA")
    return dict(windows=windows, evidence_sha256={b: bodies_sha, c: census_sha})


def register_storage():
    from register_census_delta import register
    index = ROOT/"research/byte-windows.json"
    shard = ROOT/"research/byte-windows/fp-storage.json"
    old = index.read_bytes()
    require(shard.relative_to(ROOT).as_posix() in json.loads(old)["shards"], "storage shard")
    register(HERE)
    doc, storage = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
    new = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(new) == 2, "registered rows")
    storage["windows"].extend(new)
    doc["windows"] = [w for w in doc["windows"] if w not in new]
    shard.write_text(json.dumps(storage, separators=(",", ":"))+"\n", encoding="utf-8")
    fmt = dict(indent=2) if old.startswith(b"{\n") else dict(separators=(",", ":"))
    index.write_text(json.dumps(doc, ensure_ascii=False, **fmt)+"\n", encoding="utf-8")


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument("db", type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    main(ap.parse_args())
