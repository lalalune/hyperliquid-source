# SPDX-License-Identifier: MIT
"""RE-012 #3927. Static #115 peer IP builder placement and replay."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
from tempfile import TemporaryDirectory

import capstone


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
C = runpy.run_path(str(HERE / "compiler.py"))
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
PRIOR = HERE.parent / "RE-012-node115-gossip-computed-ips"
IP = runpy.run_path(str(PRIOR / "ip115.py"))
import unwind_compare_115 as U
import x86_115 as X
from unwind_compare_115 import require

ENTRY, MODEL, SIZE = IP["BUILD"], 0x8000000, 1760
SHARD = ROOT / "research/byte-windows/node-runtime-computed-ips.json"
DIRECT = {"select": 0x5345da0, "fold": 0x543d120, "signers": 0x451d7f0, "pairs": 0x5b95f50,
          "ordered": 0x4dbfa80, "excluded": 0x5347470, "finish": 0x5347fe0,
          "clone_subtree": 0x522d980, "dying_next": 0x51dc470, "L1Map": 0x5b0d780,
          "BTreeSet": 0x5242510, "_Unwind_Resume": 0x63f0a50}
SLOTS = {"project": (0x64e8d08, 0x4224b30), "mains": (0x64e5be8, 0x46f3fc0),
         "unwrap_failed": (0x64df830, 0x1680c10), "panic_in_cleanup": (0x64df4c0, 0x1680cab)}
LOCATION = 0x64a3eb8
MEMCMP = 0x64dfb50


def decode(start, body):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    refs, lengths = [], {}
    for op in cs.disasm(body, start):
        lengths[op.address] = op.size
        if op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_IMM:
            refs.append([op.address-start+op.imm_offset, 4, op.operands[0].imm])
        elif "rip" in op.op_str:
            kind = {"lea": 2, "mov": 9, "call": 9}[op.mnemonic]
            refs.append([op.address-start+op.disp_offset, kind, op.address+op.size+op.disp])
    require(sum(lengths.values()) == len(body), "incomplete function")
    return refs, lengths


def check_image(image):
    for start, call in ((0x2af7150, 0x2af7272), (0x4dfe6d0, 0x4dfe807)):
        opcode, disp = struct.unpack("<2si", image.body(call, 6))
        slot = call + 6 + disp
        require(image.fdes[start]["end"] > call + 6 and opcode == b"\xff\x15" and
                slot == 0x64e5bf0 and image.slots[slot] == hex(ENTRY), "caller")
    # The only direct destination without an FDE is a PLT entry.
    resume = DIRECT["_Unwind_Resume"]
    pos = image._offset(".plt", resume)
    opcode, delta = struct.unpack_from("<2si", image.data, pos)
    plt = image.secs[".rela.plt"]
    rows = image.data[plt["offset"]:plt["offset"]+plt["size"]]
    info, = [i for addr, i, add in struct.iter_unpack("<QQq", rows)
             if addr == resume+6+delta and add == 0]
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    require(opcode == b"\xff\x25" and info & 0xffffffff == 7 and
            symbols[info >> 32][0] == "_Unwind_Resume", "exception resumption import")
    for dest in DIRECT.values():
        require(dest in image.fdes or dest == 0x63f0a50, "helper FDE")
    for slot, dest in SLOTS.values():
        require(image.slots[slot] == hex(dest) and dest in image.fdes, "GOT")
    dyn = image.secs[".rela.dyn"]
    info, = [i for slot, i, add in struct.iter_unpack(
        "<QQq", image.data[dyn["offset"]:dyn["offset"]+dyn["size"]]) if slot == MEMCMP and not add]
    require(info & 0xffffffff == 6 and symbols[info >> 32][0] == "memcmp", "memcmp import")
    target = image.body(ENTRY, SIZE)
    require(image.fdes[ENTRY]["end"] == ENTRY + SIZE and sha256(target).hexdigest() ==
            "de7c83db57d7837645786f063ff7ff0629e54956ef59e5b185d79a5eb2c3dddf", "builder")
    return target


def location(image, obj, f, at):
    _, sym, _ = obj.relocations(f[1])[at+f[2]]
    _, _, idx, off, _ = obj.syms[sym]
    raw = obj.section(idx)[off:off+24]
    kind, sym, delta = obj.relocations(idx)[off]
    _, _, section, base, _ = obj.syms[sym]
    name = obj.section(section)[base+delta:base+delta+90]
    pos = image._offset(".data.rel.ro", LOCATION)
    text = image._offset(".rodata", 0x4449e9)
    require(kind == 1 and raw == bytes(8)+struct.pack("<QII", 90, 306, 46) and
            raw == image.data[pos:pos+24] and image.slots[LOCATION] == "0x4449e9" and
            name == image.data[text:text+90] and name.endswith(b"collections/btree/map.rs"), "location")
    return LOCATION


def compare(image, obj, target):
    f, = [r for r in obj.functions() if r[0][0] == "view"]
    info = W["function"](obj, f)
    body = bytearray.fromhex(info["body"])
    raw_equal = sum(x == y for x, y in zip(body, target))
    refs = []
    for row in info["fields"]:
        name, kind, at = (row[k] for k in ("symbol", "kind", "offset"))
        require(row["addend"] == -4 and body[at:at+4] == bytes(4), "object displacement")
        if kind == 4:
            addr, = [a for key, a in DIRECT.items() if key in name]
        elif kind == 9:
            if name == "memcmp":
                addr = MEMCMP
            else:
                addr, = [s for key, (s, _) in SLOTS.items() if key in name]
        else:
            require(kind == 2, "unknown relocation")
            addr = location(image, obj, f, at)
        refs.append([at, kind, addr])
        struct.pack_into("<i", body, at, addr-(MODEL+at+4))
    fields, lengths = decode(ENTRY, target)
    bound, model_lengths = decode(MODEL, bytes(body))
    require(bound == refs, "independent placement")
    frames = [dict(W["unwind"](frame), sites=[list(row) for row in frame["sites"]])
              for frame in (image.frame(ENTRY), obj.frame(f[1], f[2]))]
    return dict(compiler=info, target_fields=fields, model_fields=refs, raw_equal=raw_equal,
                frames=frames, instructions=[len(lengths), len(model_lengths)]), bytes(body)


def check_frame(first, second):
    cfa = bytes.fromhex(second["cfa"])
    require(second["cfa"] == first["cfa"] + "00000000" and
            dict(second, cfa=U.trimmed(cfa).hex()) == first and len(first["sites"]) == 12, "unwind")


def bind(record, target):
    body = bytearray.fromhex(record["compiler"]["body"])
    require(len(body) == len(target) == SIZE and record["instructions"] == [392, 392], "extent")
    check_frame(*record["frames"])
    decoded, _ = decode(ENTRY, target)
    require(len(decoded) == 22 and decoded == record["model_fields"] == record["target_fields"],
            "ordered destinations")
    raw = [k for k, (x, y) in enumerate(zip(body, target, strict=True)) if x != y]
    fields = []
    stop = 0
    for f, (pos, kind, dest) in zip(record["compiler"]["fields"], decoded, strict=True):
        require((f["offset"], f["kind"], f["addend"]) == (pos, kind, -4) and stop <= pos <= SIZE-4
                and body[pos:pos+4] == bytes(4), "compiler displacement")
        struct.pack_into("<i", body, pos, dest-4-(ENTRY+pos))
        stop = pos+4
        fields.append(dict(f, address=dest))
    return bytes(body), dict(start=hex(ENTRY), length=SIZE, fields=fields, raw_differences=raw,
                             fixed_equal=SIZE-4*len(fields), sha256=sha256(body).hexdigest(),
                             remaining=[i for i in range(SIZE) if target[i] != body[i]])


def window(row):
    return dict(schema_version=1, windows=[
        dict(id="node115-runtime-computed-ips-5b2aa70", component="node-runtime", target="node115",
             start=ENTRY, end=ENTRY+SIZE, label="Computed peer IP view at 0x5b2aa70",
             source_kind="Rust 1.95.0, scheduled LLVM IR, placed RELA",
             boundary_basis="Complete FDE, two GOT callers, normalized unwind and 204 offline cases",
             target_body_sha256=row["sha256"], evidence=str((HERE/"records.json").relative_to(ROOT)),
             source=dict(path=str((HERE/"placed.bin").relative_to(ROOT)), encoding="binary",
                         offset=0, length=SIZE, body_sha256=row["sha256"]))])


def replay(code, cases):
    # Relocate the model only. All nested helpers keep the prior evaluator's
    # boundaries. Forbid instruction fetches in the original builder.
    runner = IP["Ips"](IP["x"].load_image())
    m = runner.machine
    runner.init_keys()
    read, run = m.read_code, m.run

    def fetch(pc, n):
        require(not ENTRY <= pc < ENTRY+SIZE, "original builder reached")
        if MODEL <= pc < MODEL+len(code):
            return bytearray(code[pc-MODEL:pc-MODEL+n])
        return read(pc, n)

    m.read_code = fetch
    m.run = lambda pc, args, stack=(): run(MODEL if pc == ENTRY else pc, args, stack)
    for i, (q, expected) in enumerate(cases):
        require(runner.make(q) == expected, f"replay case {i}")
    seen = sorted(pc-MODEL for pc in m.seen if MODEL <= pc < MODEL+len(code))
    require(0 in seen and not any(ENTRY <= pc < ENTRY+SIZE for pc in m.seen), "builder entry")
    return dict(cases=len(cases), steps=m.steps, visited=seen)


def cleanup(code, start, sites):
    """At each throwing boundary, start in its actual landing pad with
    an exception in RAX. Stop at each destructor and at resume or abort."""
    owned = {"selected": 0xa0, "main": 0xb8, "map": 0xf8, "excluded": 0xe0, "finished": 0x70}
    first = ["selected"]
    second = ["main", *first]
    third = ["excluded", "map", *first]
    expected = {0x1a6: first, 0x1b0: first, 0x210: first, 0x436: second, 0x448: second,
                0x4b1: ["map", *second], 0x51e: third, 0x549: ["finished", *third],
                0x666: ["finished", *third]}
    stack, exception = X.STACK_TOP-0x300, X.HEAP_BASE+0x100
    m = X.Machine(None)
    slot, panic = SLOTS["panic_in_cleanup"]
    m.memory.statics[slot] = panic
    seen, results = set(), []

    def landing(pc, double):
        (pad, action), = [(p, a) for off, n, p, a in sites if off <= pc < off+n]
        require(pad > 0 and action == int(double), "landing pad")
        m.regs = [X.POISON]*16
        m.regs[X.RSP], m.regs[X.RAX], m.regs[X.RDX] = stack, exception + int(double), 0
        return pad

    def read(pc, n):
        require(start <= pc < start+len(code), "cleanup bounds")
        return bytearray(code[pc-start:pc-start+n])

    for call, drops in expected.items():
        require(X.decode(read, start+call).op in ("call", "calli"), "throwing call")
        for fail_at in range(len(drops)+1):
            trace = []
            pc = landing(call, False)
            for _ in range(32):
                seen.add(pc)
                row = X.decode(read, start+pc)
                if row.op not in ("call", "calli"):
                    pc = m.step(row)-start
                    continue
                target = row.target if row.op == "call" else m.get(row.a, 8)
                arg = m.regs[X.RDI]
                if target == DIRECT["_Unwind_Resume"]:
                    require(not fail_at and trace == drops and arg == exception, "resume")
                    break
                if target == panic:
                    require(fail_at and trace == drops[:fail_at], "abort")
                    break
                name, = [k for k, offset in owned.items() if stack+offset == arg]
                require(target == DIRECT["L1Map" if name == "map" else "BTreeSet"], "drop type")
                trace.append(name)
                for reg in X.VOLATILE:
                    m.regs[reg] = X.POISON
                pc = landing(pc, True) if len(trace) == fail_at else row.next-start
            else:
                raise ValueError("cleanup failed to terminate")
            results.append([call, fail_at, trace, "abort" if fail_at else "resume"])
    return dict(traces=results, visited=sorted(seen))


def measure(objects):
    image = U.load_target()
    target = check_image(image)
    baseline = json.loads((PRIOR / "records.json").read_bytes())
    raw = (PRIOR / "cases.jsonl").read_bytes()
    require(sha256(raw).hexdigest() == baseline["cases_sha256"] and
            baseline["target"] == U.SHA256, "fixture identity")
    cases = [json.loads(line) for line in raw.splitlines()]
    (plain, original), (final, model) = [compare(image, U.Object(obj), target) for obj in objects]
    require(len(original) == 1803 and plain["instructions"] == [392, 398], "negative build")
    code, row = bind(final, target)
    require(code == target, "unplaced differences")
    a, b = [cleanup(data, start, frame["sites"]) for data, start, frame in
            zip((target, model), (ENTRY, MODEL), final["frames"], strict=True)]
    require(a == b, "cleanup divergence")
    for record, program in ((plain, original), (final, model)):
        record["replay"] = replay(program, cases)
    expected = sorted(int(pc, 16)-ENTRY for pc, op in baseline["instructions"].items()
                      if ENTRY <= int(pc, 16) < ENTRY+SIZE and op[2])
    require(final["replay"] == dict(cases=204, visited=expected, steps=baseline["steps"]), "coverage")
    visited = set(expected) | set(a["visited"])
    missing = sorted(set(decode(0, code)[1]) - visited)
    inputs = [HERE / "compiler.py", HERE / "model.rs", PRIOR / "ip115.py", PRIOR / "records.json",
              PRIOR / "cases.jsonl", ROOT / "tools/staking_listed_set115.py", ROOT / "tools/x86_115.py",
              ROOT / "tools/unwind_compare_115.py", HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"]
    sources = {str(f.relative_to(ROOT)): sha256(f.read_bytes()).hexdigest() for f in inputs}
    return code, dict(target_sha256=U.SHA256, sources=sources, plain=plain, compiler_result=final,
                      cleanup=a, missing=missing, records=[row])


def main():
    check_manifest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        code, packet = measure(C["build"](Path(tmp)))
    row, = packet["records"]
    for path, value in ((HERE / "placed.bin", code), (HERE / "records.json", packet), (SHARD, window(row))):
        data = value if isinstance(value, bytes) else (json.dumps(value, indent=2)+"\n").encode()
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
    print("Linux x86-64 node #115", packet["target_sha256"])
    for key in ("plain", "compiler_result"):
        rec = packet[key]
        replayed = rec["replay"]
        print(key, len(rec["compiler"]["body"])//2, "raw bytes equal", rec["raw_equal"],
              "replays", replayed["cases"], "visited", len(replayed["visited"]), "steps", replayed["steps"])
    print(hex(ENTRY), "fixed equal", row["fixed_equal"], "placed equal", len(code), "22 fields")
    print("Matched 12 LSDA sites and", len(packet["cleanup"]["traces"]), "cleanup paths,",
          len(packet["missing"]), "unvisited instructions")


if __name__ == "__main__":
    main()
