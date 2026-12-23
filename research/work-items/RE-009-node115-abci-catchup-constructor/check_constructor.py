"""Rebuild and bind the #115 catch-up constructor and its engine cleanup."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items").resolve()
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
from measure import SHA, Target, compare, imports_check, refs, require, sha, stable_symbols, uw

START, SIBLING, DROP = 0x2D275D0, 0x5A08F80, 0x2E04380
POLL, APPLY, STEP = 0x2B1DF60, 0x2D23610, 0x2D25620
BOX, STORAGE, RESUME = 0x2E02D90, 0x2DF7710, 0x63F0A50
REGISTER, COPY, FREE, ARC, PANIC = 0x64E80E8, 0x64DF508, 0x64DF4A0, 0x64E76F8, 0x64DF4C0
DEST = {
    START: [REGISTER, COPY, STEP, FREE, FREE, COPY, DROP, ARC, BOX, RESUME, PANIC],
    DROP: [BOX, ARC, STORAGE, ARC, STORAGE, RESUME, PANIC],
}
OTHER = [REGISTER, COPY, 0x5A07EC0, FREE, FREE, COPY, 0x5A59A70, 0x64E6EB0, 0x5A57E10, RESUME, PANIC]
SLOTS = {REGISTER: 0x38C6590, FREE: 0x635DE30, ARC: 0x5A8C0F0, PANIC: 0x1680CAB}
SYMBOL = {
    START: "initial",
    STEP: "5probe4step17h",
    DROP: "drop_in_place$LT$probe..Engine$GT$",
    BOX: "drop_in_place$LT$alloc..boxed..Box$LT$probe..Exchange$GT$",
    STORAGE: "drop_in_place$LT$probe..Storage$GT$",
    RESUME: "_Unwind_Resume",
    REGISTER: "register_engine",
    FREE: "_rjem_sdallocx",
    COPY: "memcpy",
    ARC: "AtomicU64E9drop_slow",
    PANIC: "16panic_in_cleanup",
}
FLAGS = ["--edition=2024", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3", "-Coverflow-checks=yes"]
UP = BASE / "RE-001-node115-foundation-boxed-state-arc-drop/up.rs"
TRACKING = BASE / "RE-001-engine-cleanup-38f92a0/engine.rs"
ALLOC = BASE / "RE-009-node115-abci-maintenance-thread/probe/alloc.rs"


def build(control=False, test=False):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        src = HERE / "probe.rs"
        if test:
            subprocess.run(["rustc", "+1.95.0", *FLAGS, "--test", src, "-o", out/"tests"], check=True)
            subprocess.run([out/"tests", "--exact", "tests::ownership", "--quiet"], check=True, stdout=subprocess.PIPE)
        if control:
            text = src.read_text().replace("0xf6401a", "0xf6401b")
            text = text.replace('("../RE-', '("' + str(BASE) + '/RE-')
            text = text.replace('path = "../RE-', 'path = "' + str(BASE) + '/RE-')
            src = out / "negative.rs"
            src.write_text(text)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--crate-type=rlib", "-Zshare-generics=yes",
                        "-Cembed-bitcode=yes", "--crate-name=up", UP, "-o", out/"libup.rlib"],
                       check=True, env={**os.environ, "RUSTC_BOOTSTRAP": "up"})
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "--emit=obj", "-Ccodegen-units=4", "-Clto=thin",
                        "--crate-name=probe", "--extern", f"up={out}/libup.rlib", "--out-dir", out, src],
                       check=True)
        objects = [uw.Object(f.read_bytes()) for f in sorted(out.glob("probe.probe.*.rcgu.o"))]
        bodies = {}
        for address in (START, DROP, STEP, BOX, STORAGE):
            (obj, sec, pos, size, name), = [
                (obj, sec, pos, size, n) for obj in objects
                for names, sec, pos, size in obj.functions() for n in names if SYMBOL[address] in n
            ]
            fields = [(dict(offset=k-pos, width=4, kind=kind, addend=add), obj.symbol(sym))
                      for k, (kind, sym, add) in sorted(obj.relocations(sec).items()) if pos <= k < pos+size]
            bodies[address] = (name, obj.body(sec, pos, size)[0], fields, obj.frame(sec, pos))
        return bodies


def context(t):
    imports_check(t)  # includes the memcpy GLOB_DAT and _Unwind_Resume PLT
    require(all(t.relative[k] == address for k, address in SLOTS.items()), "GOT")
    calls = []
    for parent, pc, callee in [(POLL, 0x2B1E1F8, START), (APPLY, 0x2D24ED9, STEP),
                               (START, 0x2D2766F, STEP)]:
        body = t.body(parent)
        sites = [i.address for i, d in refs(t, parent, body).values() if d == callee and i.mnemonic == "call"]
        require(sites == [pc], str(sites))
        calls.append(dict(parent=hex(parent), site=hex(pc), callee=hex(callee), body_sha256=sha(body)))
    anchors = {
        0x2B1E194: "mov r14, qword ptr [rbx + 0x28]",
        0x2B1E1BB: "mov qword ptr [rax + 0x10], r14",
        0x2B1E1C7: "mov word ptr [rsp + 0x630], 0",
        0x2B1E1D9: "mov qword ptr [rsp + 0x200], 2",
        0x2B1E1ED: "lea r12, [rsp + 0x200]",
    }
    code = {i.address: f"{i.mnemonic} {i.op_str}" for i in t.disassemble(POLL, t.body(POLL))}
    require(all(code[k] == v for k, v in anchors.items()), "catch-up input")
    return dict(calls=calls, anchors={hex(k): v for k, v in anchors.items()})


def bind(t, va, source, fields, names):
    """Resolve by ABI role, independent of any displacement read from the candidate."""
    native = t.body(va)
    edges = refs(t, va, native)
    require(set(edges) == {r["offset"] for r, _ in fields}, "operands")
    binary = bytearray(source)
    links = []
    for (r, sym), dest in zip(fields, DEST[va], strict=True):
        k = r["offset"]
        got = dest in SLOTS or dest == COPY
        require(r == dict(offset=k, width=4, kind=9 if got else 4, addend=-4), str(r))
        require((names[dest] == sym if dest in names else SYMBOL[dest] in sym), sym)
        insn, actual = edges[k]
        require(insn.mnemonic == ("jmp" if va == DROP and k == 56 else "call"), hex(insn.address))
        require(source[k:k+4] == bytes(4) and actual == dest, hex(dest))
        link = dict(offset=k, symbol=sym, destination=hex(dest))
        if dest in SLOTS:
            link["slot_target"] = hex(t.relative[dest])
        links.append(link)
        struct.pack_into("<i", binary, k, dest-va-k-4)
        bad = bytearray(native)
        bad[k] ^= 1
        require(refs(t, va, bad)[k][1] != dest, "wrong destination")
    require(binary == native, "placement")
    return links


def measure(t, built):
    image = uw.Image(t.data)
    names = {k: v[0] for k, v in built.items()}
    doc = dict(target_sha256=SHA, records=[], context=context(t),
               inputs={str(p.relative_to(BASE)): sha(p.read_bytes()) for p in (TRACKING, ALLOC, UP)})
    raw = bytearray()
    for va in DEST:
        name, source, fields, frame = built[va]
        native = t.body(va)
        rows = [r for r, _ in fields]
        result = compare(source, native, rows)
        require(result["relocation_qualified"], str(result))
        links = bind(t, va, source, fields, names)
        end = len(native)
        mask = {k for row in rows for k in range(row["offset"], row["offset"]+4)}
        for k in range(end):
            bad = bytearray(native)
            bad[k] ^= 1
            require(compare(source, bad, rows)["relocation_qualified"] == (k in mask), str(k))
        target = image.frame(va)
        require(frame["personality"] == "rust_eh_personality" and target["personality"] == "0x5cad7b0",
                "personality")
        delta = uw.differences(frame, target)
        n = uw.program_end(frame["cfa"])
        require(set(delta) <= {"cfa", "personality"} and frame["lsda"] == target["lsda"] and
                n == uw.program_end(target["cfa"]) and frame["cfa"][:n] == target["cfa"][:n], str(delta))
        require("range" in uw.differences(dict(frame, range=end-1), target), "short FDE")
        peers = [v for v, f in t.fdes.items() if f["end"]-v == end]
        matches = [v for v in peers if compare(source, t.body(v), rows)["relocation_qualified"]]
        require(va in matches, hex(va))
        if va == START:
            require(matches == [START, SIBLING], str(matches))
            twin = t.body(SIBLING)
            other = [d for _, (_, d) in sorted(refs(t, SIBLING, twin).items())]
            changed = [r["offset"] for r, lhs, rhs in zip(rows, DEST[va], other, strict=True) if lhs != rhs]
            require(other == OTHER and changed == [160, 274, 296, 304], "sibling")
            require(t.relative[other[7]] == SLOTS[ARC], "shared slow release")
            doc["sibling"] = dict(start=hex(SIBLING), sha256=sha(twin), targets=list(map(hex, other)),
                                  changed_fields=changed)
        doc["records"].append(dict(start=va, end=va+end, fde=hex(t.fdes[va]["fde"]), symbol=name,
                                   source_offset=len(raw), source_body_sha256=sha(source), target_body_sha256=sha(native),
                                   relocations=rows, bindings=links, comparison=result, target_frame=target,
                                   compiler_frame=frame, equal_size=len(peers), matches=list(map(hex,matches))))
        raw.extend(source)
        print(hex(va), end, "raw", result["raw_equal_bytes"], "outside", end-len(mask),
              "fields", len(rows), "placed", end, "unwind", delta, "peers", len(peers), "matches", len(matches))
    return bytes(raw), json.dumps(doc, indent=2, default=bytes.hex).encode() + b"\n"


def run(write):
    t = Target()
    require(sha(t.data) == SHA, "digest")
    print("node #115", SHA, *FLAGS)
    first = build(test=True)
    raw, census = measure(t, first)
    second, records = measure(t, build())
    require(raw == second and stable_symbols(census) == stable_symbols(records), "two builds")
    wrong = build(control=True)[START][1]
    rows = [r for r, _ in first[START][2]]
    delta = compare(wrong, t.body(START), rows)
    require(delta["non_relocation_difference_offsets"] == [125], str(delta))
    print("changed date", sha(wrong), "differences", delta["non_relocation_difference_offsets"])
    for path, data in [(HERE/"bodies.bin", raw), (HERE/"census.json", census)]:
        if write:
            path.write_bytes(data)
        old = path.read_bytes()
        require((data == old if path.suffix == ".bin" else stable_symbols(data) == stable_symbols(old)), path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    run(parser.parse_args().write)
