"""RE-011 #3922. Static node #115 eth_call override disposal. MIT."""
import argparse
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-011-i3922-call-cancellation")
import cancel as c
from cancel import (BOX, FREE, PANIC, RESUME, TREE, byte_progress, digest, direct,
                    measure, name, readers, registry, require, rpc, unwind)

DROP = 0x29f3540
ADAPTER = 0x2a098b0
BIN, DOC = HERE / "drop.bin", HERE / "records.json"
SOURCE = c.HERE / "app.rs"
ROOT = "    black_box(std::mem::drop::<Box<BlockOverrides>> as fn(_));"
LABEL = "core::mem::drop::<alloc::boxed::Box<model::BlockOverrides>>"


def compile_model(mode=None):
    src = SOURCE.read_text(encoding="utf-8")
    token = "pub fn entry() {"
    require(src.count(token) == 1, "entry point")
    src = src.replace(token, token+"\n"+ROOT)
    if mode == "shift":
        # Keep 312 bytes but move the optional tree forward one word.
        src = src.replace("[u64; 24],", "[u64; 25],").replace("[u64; 11],", "[u64; 10],")
    args = [*c.FLAGS, *(["--cfg", "wide"] if mode == "wide" else []), "app.rs"]
    wanted = {LABEL: DROP, "core::ptr::drop_in_place::"+c.SYMS[BOX]: BOX, c.SYMS[TREE]: TREE}
    funcs = {}
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        (Path(tmp) / "app.rs").write_text(src, encoding="utf-8")
        subprocess.run(args, cwd=tmp, check=True)
        for path in sorted(Path(tmp).glob("*.rcgu.o")):
            obj = unwind.Object(path.read_bytes())
            for f in obj.functions():
                key = name(f[0][0])
                if key in wanted:
                    a = wanted[key]
                    require(a not in funcs, "duplicate")
                    funcs[a] = (obj, *f)
    require(set(funcs) == {DROP, BOX, TREE}, "missing helper")
    return funcs, dict(command=args, source_sha256=digest(src.encode()))


def bind(image, funcs, row, code):
    if row["start"] != DROP:
        return c.bind(image, funcs, row, code)
    obj, _, sec, pos, size = funcs[DROP]
    out = bytearray(obj.body(sec, pos, size)[0])
    for field, ref in zip(row["relocations"], (TREE, FREE, FREE, RESUME), strict=True):
        off = field["offset"]
        k, idx, add = obj.relocations(sec)[pos+off]
        label, _, sh, val, _ = obj.syms[idx]
        sym = name(obj.text(label))
        dest = ref
        if ref == TREE:
            require(k == 4 and sh == 0 and obj.text(label) in funcs[TREE][1],
                    "cross-CGU iterator")
            sym = name(funcs[TREE][1][0])
        elif ref == FREE:
            dest = image.relative[ref]
            require(k == 9 and (dest, sym) == c.GOT[ref], "allocator")
        else:
            require(k == 4 and sym == "_Unwind_Resume", "resume")
        require(add == -4 and out[off:off+4] == bytes(4), "RELA")
        struct.pack_into("<i", out, off, ref-DROP-off+add)
        field.update(symbol=sym, reference=ref, destination=dest)
    return out == code


def compare(image, target):
    funcs, build = compile_model()
    records = []
    for a in (DROP, BOX, TREE):
        f = funcs[a]
        obj, ns, sec, pos, n = f
        row, body, code = (c.iterator(f, image, target) if a == TREE
                           else measure(f, a, image, target))
        require(bind(image, funcs, row, code), "placement")
        row["placed_sha256"] = digest(code)
        if row["sites"]:
            elf = rpc.ELFFile(io.BytesIO(obj.data))
            table = elf.get_section_by_name(".gcc_except_table."+ns[0]).data()
            require(table == image.read(row["lsda"], len(table), ".gcc_except_table"), "LSDA")
            row["lsda_hex"] = table.hex()
        if a == DROP:
            blob = body
            fields = row["relocations"]
            for j, r in enumerate(fields):
                require(not byte_progress.compare(body, code, fields[:j]+fields[j+1:])[
                    "relocation_qualified"], "missing mask")
                bad = bytearray(code)
                bad[r["offset"]] ^= 1
                require(byte_progress.compare(body, bad, fields)["relocation_qualified"] and
                        not bind(image, funcs, row, bad), "redirect")
        records.append(row)
    return dict(target_sha256=readers.SHA, base_source_sha256=digest(SOURCE.read_bytes()),
                build=build, records=records[:1], witnesses=records[1:]), blob


def controls(blob):
    results = {}
    for mode in ("wide", "shift"):
        funcs, build = compile_model(mode)
        obj, _, sec, pos, n = funcs[DROP]
        b, fields = obj.body(sec, pos, n)
        delta = [i for i, (x, y) in enumerate(zip(b, blob, strict=True)) if x != y]
        require(delta == ([15, 25, 37, 44, 148, 176] if mode == "wide" else [15, 25, 37, 44]),
                f"{mode}: {delta}")
        require(not any(x <= j < x+w for x, w in fields for j in delta), "masked change")
        results[mode] = dict(**build, length=n, body_sha256=digest(b), differences=delta)
    return results


def guard(code):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = list(md.disasm_lite(code, ADAPTER))
    require(ins[-1][0]+ins[-1][1] == ADAPTER+len(code), "adapter decode")
    ops = {va: (size, op+" "+arg) for va, size, op, arg in ins}
    snippets = {}

    def check(start, *expected):
        va = start
        for want in expected:
            n, actual = ops[va]
            require(actual == want, f"{va:#x} {actual} != {want}")
            va += n
        snippets[hex(start)] = code[start-ADAPTER:va-ADAPTER].hex()

    check(0x2a098cc, "lea rdi, [rsp + 0xcd0]", "mov edx, 0x210", "call qword ptr [rip + 0x3ad5c29]")
    check(0x2a09b33, "mov r14, qword ptr [rsp + 0xed8]")
    check(0x2a09bb5, "test r14, r14", "sete al", "mov dword ptr [rsp + 0x2c], eax",
          "je 0x2a0a32d")
    check(0x2a09cd3, "mov rax, qword ptr [r14 + 0xc0]", "mov rbx, qword ptr [r14 + 0xc8]",
          "mov r15, qword ptr [r14 + 0xd0]", "mov r12, qword ptr [r14 + 0xd8]")
    check(0x2a0a31d, "mov esi, 0x138", "mov rdi, r14", "xor edx, edx",
          "call qword ptr [rip + 0x3ad5173]")
    check(0x2a0ab5d, "mov rbx, rax", "jmp 0x2a0ab96")
    check(0x2a0ab80, "mov rdi, r15", "mov rsi, r12", "call 0x2444fa0",
          "cmp qword ptr [rsp + 0x8c8], 0", "jne 0x2a0ab80")
    check(0x2a0ab96, "mov dword ptr [rsp + 0x2c], 0", "mov esi, 0x138",
          "mov rdi, r14", "xor edx, edx", "call qword ptr [rip + 0x3ad48f2]")
    check(0x2a0ac0a, "test r14, r14", "setne al", "test byte ptr [rsp + 0x2c], al",
          "je 0x2a0ac1e", "mov rdi, r14", "call 0x29f3540")
    check(0x2a0ac9e, "mov rdi, qword ptr [rsp + 0xed8]", "call 0x29e20e0", "jmp 0x2a0ac7c")
    require([va for va, _, _, arg in ins if "[rsp + 0x2c]" in arg] ==
            [0x2a09bbb, 0x2a0ab96, 0x2a0ac10], "flag references")
    return snippets


def adapter(image, target):
    end = image.fdes[ADAPTER]
    code = image.read(ADAPTER, end-ADAPTER, ".text")
    snippets = guard(code)
    for address in (0x2a09bb9, 0x2a0ac0e):
        bad = bytearray(code)
        bad[address-ADAPTER] ^= 1  # interchange sete and setne
        try:
            guard(bad)
        except ValueError:
            continue
        raise ValueError("accepted changed null test")
    frame = target.frame(ADAPTER)
    references = []
    for site, dest, pad in [(0x2a09f42, TREE, 0x2a0ab62), (0x2a0a0e6, TREE, 0x2a0ab5d),
                            (0x2a0aad1, TREE, 0x2a0aae6), (0x2a0ab86, TREE, 0x2a0abe1),
                            (0x2a0ac19, DROP, 0x2a0acb3),
                            (0x2a0aca6, BOX, 0x2a0acad)]:
        require(site in direct(image, ADAPTER, dest, 4 if dest == TREE else 1), "call")
        row, = [r for r in frame["sites"] if r[0] <= site-ADAPTER < r[0]+r[1]]
        require(ADAPTER+row[2] == pad, "pad")
        if dest != TREE or site in (0x2a0aad1, 0x2a0ab86):
            raw = image.read(pad, 6, ".text")
            require(raw[:2] == b"\xff\x15" and pad+6+struct.unpack_from("<i", raw, 2)[0]
                    == PANIC and image.relative[PANIC] == 0x1680cab, "second unwind")
        references.append(dict(site=site, destination=dest, region=row, landing_pad=pad))
    for site in (0x2a0a327, 0x2a0aba8):
        raw = image.read(site, 6, ".text")
        require(raw[:2] == b"\xff\x15" and site+6+struct.unpack_from("<i", raw, 2)[0] == FREE,
                "same free slot")
    return dict(start=ADAPTER, end=end, sha256=digest(code), fde=frame["fde"],
                lsda=frame["lsda_va"], calls=references, bytes_by_va=snippets,
                from_worker=direct(image, 0x2a4dc20, ADAPTER, 2))


def register(row):
    source, proof = [str(p.relative_to(Path.cwd())) for p in (BIN, DOC)]
    ident = "node115-i3922-block-override-drop-29f3540"
    for w in registry.load()["windows"]:
        if w["target"] == "node115" and w["start"] < row["end"] and DROP < w["end"]:
            require(w["id"] == ident and w["source"]["body_sha256"] == row["source_body_sha256"],
                    f"overlap {w['id']}")
    entry = dict(id=ident, component="evm-rpc", target="node115", start=DROP, end=row["end"],
                 dependency="rust-core", label="eth_call boxed block override disposal (0x29f3540)",
                 target_body_sha256=row["target_body_sha256"],
                 source=dict(path=source, encoding="binary", offset=0,
                             body_sha256=row["source_body_sha256"]),
                 source_kind="Unplaced rustc ThinLTO core::mem::drop monomorphization",
                 boundary_basis="Full FDE, CFA, LSDA and adapter xref in rebuild.py",
                 evidence=proof, relocations=dict(path=proof, pointer=["records", 0, "relocations"]))
    registry.upsert_windows([entry], shard="research/byte-windows/fp-evm-rpc.json",
                            evidence={p: digest(Path(p).read_bytes()) for p in (source, proof)})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    image, target = readers.Image(), unwind.load_target()
    doc, blob = compare(image, target)
    require((doc, blob) == compare(image, target), "build drift")
    doc.update(controls=controls(blob), adapter=adapter(image, target), resume=c.check_plt(image))
    data = (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()
    if args.write:
        BIN.write_bytes(blob)
        DOC.write_bytes(data)
    require(BIN.read_bytes() == blob and DOC.read_bytes() == data, "packet drift")
    print("RE-011 #3922 node #115", readers.SHA)
    print(*doc["build"]["command"])
    print("two builds agree", digest(blob))
    print("ELF VA end size raw outside fields RELA sites")
    for role in ("records", "witnesses"):
        for r in doc[role]:
            print(role, hex(r["start"]), hex(r["end"]), r["end"]-r["start"], r["raw_equal_bytes"],
                  r["equal_non_relocation_bytes"], len(r["relocations"]), len(r["sites"] or []))
    for ref in doc["adapter"]["calls"]:
        print("call target pad", *(hex(ref[k]) for k in ("site", "destination", "landing_pad")))
    for mode, control in doc["controls"].items():
        print(mode, control["length"], control["differences"])
    print("rejected short FDE, opcode, each missing mask and redirect, inverted guard tests")
    if args.register:
        register(doc["records"][0])
