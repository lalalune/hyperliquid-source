"""Predict the NoSubscriber downcast constant slot from other live references in #115."""
import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile
from bisect import bisect_right
from collections import defaultdict
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
LINKER = HERE.parent / "RE-002-node115-tracing-subscriber-link/rebuild.py"
if sha256(LINKER.read_bytes()).hexdigest() != "1db1501a446ee269b8fb67874fff660288a533f65f794ba3d58274be80d2205e":
    raise ValueError("subscriber linker changed")
trace = SimpleNamespace(**runpy.run_path(str(LINKER)))
require, digest = trace.require, trace.digest
VA = 0x5d006a0
TABLES = {0x7bd948: 29, 0x94a6d0: 42, 0x621bd8: 11}
TOKIO = (0x17895f0, 0x5cfeed0)


def constant_pool(e, tmp):
    lib = ctypes.CDLL("libxxhash.so.0")
    h = lib.XXH3_64bits
    h.restype, h.argtypes = ctypes.c_uint64, [ctypes.c_char_p, ctypes.c_size_t]

    def shard(word):
        return (h(word, 16) >> 27) & 31

    # Reproduce the expected ordering on independent material, with duplicates.
    root = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    linker = Path(root) / "lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    words = [sha256(str(i).encode()).digest()[:16] for i in range(1024)]
    (tmp / "input.bin").write_bytes(b"".join(words)*2)
    (tmp / "test.s").write_text('.section .rodata.cst16,"aM",@progbits,16\n.balign 16\n.incbin "input.bin"\n', encoding="utf-8")
    subprocess.run(["as", "--64", "test.s", "-o", "test.o"], cwd=tmp, check=True)
    subprocess.run([linker, "-flavor", "gnu", "-e", "0", "test.o", "-o", "test.elf"], cwd=tmp, check=True)
    with (tmp / "test.elf").open("rb") as file:
        merged = ELFFile(file).get_section_by_name(".rodata").data()
    require(merged == b"".join(sorted(words, key=shard)), "synthetic cst16 order and deduplication")

    require(e.rb % 16 == 0, "rodata alignment")
    buckets = [shard(e.ro[p:p+16]) for p in range(0, len(e.ro)-15, 16)]
    cuts = [0] + [i for i in range(1, len(buckets)) if buckets[i] < buckets[i-1]] + [len(buckets)]
    runs = sorted(((b-a, a, b) for a, b in zip(cuts, cuts[1:])), reverse=True)
    n, a, b = runs[0]
    require(n > runs[1][0] and set(buckets[a:b]) == set(range(32)), "unique longest full run")
    pool = e.ro[a*16:b*16]
    require(len({pool[i:i+16] for i in range(0, len(pool), 16)}) == n, "distinct constants")
    return dict(start=e.rb+16*a, end=e.rb+16*b, words=n, next_largest=runs[1][0],
                counts=[buckets[a:b].count(i) for i in range(32)], sha256=digest(pool),
                synthetic_sha256=digest(merged), libxxhash=lib.XXH_versionNumber())


def direct(e, lo, hi, tables, excluded):
    # A ModRM with mod = 0 and r/m = 5 can precede a RIP displacement.
    # Treat only FDE-linear decodes with a RIP operand as witnesses.
    frames = sorted(e.frames)
    dec = Cs(CS_ARCH_X86, CS_MODE_64)
    detail = Cs(CS_ARCH_X86, CS_MODE_64)
    detail.detail = True
    i32 = struct.Struct("<i").unpack_from
    pattern = re.compile(b"[" + re.escape(bytes(range(5, 64, 8))) + b"]")
    dests = set(range(lo, hi, 16)) | set(tables)
    candidates = defaultdict(list)
    for m in pattern.finditer(e.text, endpos=len(e.text)-4):
        p = m.start()+1
        q = e.base+p+4+i32(e.text, p)[0]
        if not (lo-4 <= q < hi or q in tables):
            continue
        for extra in (0, 1, 2, 4):
            if q+extra in dests:
                fde = frames[bisect_right(frames, e.base+p)-1]
                if fde not in excluded and e.base+p+4+extra <= e.frames[fde]["end"]:
                    candidates[fde].append((p, q+extra))
    result = defaultdict(list)
    for fde, entries in candidates.items():
        if all(t in result and t not in tables for _, t in entries):
            continue
        start = fde-e.base
        stop = min(e.frames[fde]["end"]-e.base, entries[-1][0]+15)
        i = 0
        for address, size, _, _ in dec.disasm_lite(e.text[start:stop], fde):
            off = address-e.base
            while i < len(entries) and entries[i][0] < off+size:
                p, dest = entries[i]
                i += 1
                if p <= off or p+4 > off+size:
                    continue
                ins = next(detail.disasm(e.text[off:off+size], address, count=1))
                if (ins.disp_offset != p-off or ins.disp != i32(e.text, p)[0]
                        or address+size+ins.disp != dest
                        or not any(v.type == X86_OP_MEM and v.mem.base == X86_REG_RIP for v in ins.operands)):
                    continue
                result[dest].append((fde, address, ins.mnemonic, p+e.base))
    return result


def referenced(e, pool, excluded):
    lo, hi = pool["start"], pool["end"]
    found = direct(e, lo, hi, TABLES, excluded)
    slots = set(range(lo, hi, 16))
    refs = {t: ("rip", *found[t][0]) for t in slots if t in found}
    counts = [len(refs)]
    for p, target in e.relative.items():
        if target in slots:
            refs.setdefault(target, ("R_X86_64_RELATIVE", 0, p, "-", 0))
    counts.append(len(refs))

    # Each LEA is followed by a signed indexed dword load and addition
    # of the same table base. The code uses RCX or RDX for that base.
    for table, n in TABLES.items():
        (fde, addr, op, field), = found[table]
        p = addr-e.base
        require(op == "lea" and field == addr+3 and
                (e.text[p:p+3]+e.text[p+7:p+14]).hex() in
                ("488d0d486304814801c8", "488d15486304824801d0"), "relative table use")
        for i in range(n):
            entry = table+4*i
            target = table+struct.unpack_from("<i", e.ro, entry-e.rb)[0]
            require(e.rb <= target < table, "relative string table")
            if target in slots:
                refs.setdefault(target, ("table", fde, addr, hex(table), entry))
    counts.append(len(refs))
    return sorted(slots - set(refs)), counts, refs


def redact(e, original, hidden):
    data = bytearray(original)
    for va in hidden:
        end = e.frames[va]["end"]
        if va == VA:
            end = (end+15) & -16
        data[va-e.base:end-e.base] = bytes(end-va)
    return bytes(data)

def rebuild(args, tmp):
    e = trace.load(args)
    original = e.text
    e.text = redact(e, original, [VA])
    pool = constant_pool(e, tmp)
    missing, counts, refs = referenced(e, pool, [VA])
    require(len(missing) == 1, "missing or ambiguous cst16 destination")
    dest, = missing
    # Remove the two users of the previously established Tokio constant too.
    # The algorithm must now refuse to select a unique destination.
    hidden = (VA, *TOKIO)
    e.text = redact(e, original, hidden)
    ambiguous, _, _ = referenced(e, pool, hidden)
    require(len(ambiguous) == 2 and dest in ambiguous, "two omitted constants")

    # Now check the vtable, code order, and the input section geometry.
    # Keep the PC32 displacement inaccessible until the address is fixed.
    p = VA-e.base
    e.text = original[:p+8]+bytes(4)+original[p+12:]
    trace.place(e)
    data, method = "2:16", "2:17"
    section = e.sections[data]
    (offset, kind, name, index, value, add), = e.sections[method]["fields"]
    require(e.placed[method] == VA and e.frames[VA]["end"] == VA+31
            and (offset, kind, index, value, add) == (8, 2, 16, 0, -4)
            and len(e.raw[data]) == 16 and section["alignment"] == 16, "relocation")
    directory = args.target_dir / "x86_64-unknown-linux-gnu/release/deps"
    obj, = directory.glob("traceprobe-*.tracing_core-*-cgu.2.rcgu.o.rcgu.o")
    with obj.open("rb") as file:
        slot = ELFFile(file).get_section(index)
        require(slot.name == ".rodata.cst16" and slot["sh_flags"] == 0x12
                and slot["sh_entsize"] == 16 and slot.data() == e.raw[data], "mergeable input")
    e.placed[data] = dest
    predicted = trace.db.prior.apply_pc32(e.raw[method], VA, [(offset, dest, add)])
    # Restore only the prediction, then independently recover the known Tokio slot.
    e.text = e.text[:p]+predicted+e.text[p+31:]
    e.text = redact(e, e.text, TOKIO)
    control, _, _ = referenced(e, pool, TOKIO)
    require(control == [0x452350] and ambiguous == sorted([dest, *control]), "Tokio holdout")

    e.text = original
    rec, code = trace.link(e, method, VA)
    rec.update(id=f"node115-tracing-typeid-{VA:x}", offset=0, end=VA+len(code), status="new")
    require(predicted == code, "predicted downcast")
    require(not any(r["start"] < rec["end"] and VA < r["end"] for r in e.old), "prior overlap")
    full = trace.uw.z.align_text(tmp, [rec], code, VA)
    require(len(full) == 32 and full == original[p:p+32], "linked code and fill")
    controls = []
    for alt in range(pool["start"], pool["end"], 16):
        if alt == dest:
            continue
        wrong = trace.db.prior.apply_pc32(e.raw[method], VA, [(offset, alt, add)])
        require(wrong != code, "wrong slot")
        if abs(alt-dest) == 16:
            controls.append([alt, digest(wrong)])
    witnesses = ["constant\tkind\tfde_start\twitness\top_or_base\tfield_or_entry"]
    for t, (kind, fde, addr, op, field) in sorted(refs.items()):
        witnesses.append(f"{t:#x}\t{kind}\t{fde:#x}\t{addr:#x}\t{op}\t{field:#x}")
    tsv = ("\n".join(witnesses)+"\n").encode()
    report = dict(target_sha256=trace.db.prior.TARGET, registry_sha256=trace.prior.REGISTRY,
                  lock_sha256=trace.LOCK, tracing_core_sha256=trace.ARCHIVE, pool=pool,
                  counts_rip_then_relative_then_tables=counts, table_lengths=TABLES,
                  witnesses_sha256=digest(tsv), destination=dest, removed_fdes=list(hidden),
                  ambiguous=ambiguous, tokio_holdout=control, alternate_slots_rejected=len(refs),
                  adjacent_controls=controls, relro=e.report["relro"], records=[rec],
                  source_type_id_sha256=digest(e.raw[data]), target_type_id_sha256=digest(e.ro[dest-e.rb:dest-e.rb+16]),
                  code_sha256=digest(code), text_sha256=digest(full), start=VA, stop=VA+len(full))
    return {"linked-code.bin": code, "linked-text.bin": full, "witnesses.tsv": tsv,
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--crate", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(content)
        else:
            require((HERE / name).read_bytes() == content, "changed " + name)
        print(digest(content), name)
