"""MIT. #3916, one Rayon mark fold on Linux x86-64 node #115. Run from repo root."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone

sys.dont_write_bytecode = True
sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as uc

ROOT = Path.cwd()
P = Path(__file__).resolve().parent.relative_to(ROOT)
W = Path("work/i3916-step2-b")
M = Path("src/node115-risk-mark-collect")
V = Path("src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src")
BASE = "73eb63e2fdfedda0ee6f19f0279163ceaad502af"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA, END = 0x24e5d00, 0x24e5f87
PRIOR = P.parent / "RE-007-i3916-risk-ownership-fold-unwind/observations.json"
OLD = P.parent / "RE-007-node115-risk-mark-collect"
ID = "node115-risk-mark-collect-fold-24e5d00"
DEPS = W / "deps/release"
FLAGS = ["--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Csymbol-mangling-version=v0", "-Ccodegen-units=256"]
check = bp.require


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def stable(value):
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in ("symbol", "object_sha256")}
    if isinstance(value, list):
        return [stable(v) for v in value]
    return value


def sha(b):
    return hashlib.sha256(b).hexdigest()


def invoke(cmd, **kw):
    return subprocess.run(cmd, text=True, check=True, **kw)


def prepare():
    W.mkdir(exist_ok=True, parents=True)
    os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    for var in ("JEMALLOC_OVERRIDE", "RUSTC_WRAPPER", "CARGO_ENCODED_RUSTFLAGS"):
        os.environ.pop(var, None)
    os.environ.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", RAYON_NUM_THREADS="1",
                      CARGO_HOME=str(ROOT/W/"cargo"), CARGO_TARGET_DIR=str(ROOT/W/"deps"),
                      TMPDIR=str(ROOT/W), RUSTUP_TOOLCHAIN="1.95.0", CFLAGS="-g0 -O1",
                      RUSTFLAGS=f"-Csymbol-mangling-version=v0 --remap-path-prefix={ROOT}=/src")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version and
          "host: x86_64-unknown-linux-gnu" in version, "compiler")
    print(version.rstrip())
    with (W/"cargo.log").open("w") as log:
        for dep in ["rayon", "tikv-jemallocator"]:
            cmd = ["cargo", "+1.95.0", "build", "-j1", "--frozen", "--release",
                   "--manifest-path", str(M/"Cargo.toml"), "-p", dep]
            print(" ".join(cmd), flush=True)
            invoke(cmd, stdout=log, stderr=log)
    return version


def build(out, control=""):
    px, fold = P/"px.rs", P/"fold.rs"
    if control == "niche":
        # Let both side words be NonZeroU64 as in the logical adjustment.
        text = px.read_text().replace("pub second: u64,", "pub second: NonZeroU64,")
        text = text.replace("second: q.second.get()", "second: q.second")
        pricing = (ROOT/M/"px/src/pricing.rs").as_posix()
        px = out/"px.rs"
        px.write_text(text.replace("../../../src/node115-risk-mark-collect/px/src/pricing.rs", pricing))
    if control == "boundary":
        text = fold.read_text().replace('#[export_name = "book_for_asset"]', '')
        fold = out/"fold.rs"
        fold.write_text(text)
        (out/"fixtures.rs").write_bytes((P/"fixtures.rs").read_bytes())
    args = ["rustc", "+1.95.0", *FLAGS, "--out-dir", str(out), f"--remap-path-prefix={ROOT}=/src"]
    invoke(["rustc", "+1.95.0", "--edition=2024", "--crate-name=node115_funding_premium",
            "--crate-type=rlib", "-Copt-level=3", "-Coverflow-checks=yes",
            "--out-dir", str(out), "src/node115-funding-premium/lib.rs"])
    funding = str(out/"libnode115_funding_premium.rlib")
    invoke([*args, str(px), "--crate-type=rlib", "--emit=link,obj", "-Csave-temps",
            "--extern", "funding="+funding])
    invoke([*args, str(fold), "--extern", "funding="+funding, "--extern", "node115_funding_premium="+funding, "-L", "dependency="+str(out), "-L", f"dependency={ROOT/DEPS/'deps'}",
            "--extern", f"px={out}/libpx.rlib", "--extern", f"rayon={ROOT/DEPS}/librayon.rlib",
            "--extern", f"tikv_jemallocator={ROOT/DEPS}/libtikv_jemallocator.rlib", "-Csave-temps", "--emit=obj,link"])
    objects = {f.name: uc.Object(f.read_bytes()) for f in sorted(out.glob("*.o"))}
    (name, obj, symbol, section, size), = [
        (file, o, sym, sh, n) for file, o in objects.items()
        for names, sh, off, n in o.functions() for sym in names if not off
        and all(x in sym for x in ("FilterMapFolder", "ListVecFolder", "consume_iter", "SliceDrain"))]
    code = obj.section(section)
    check(len(code) == size == obj.frame(section, 0)["range"], "full object function")
    linked = uc.Image((out/"fold").read_bytes())
    addr = linked.symbols[symbol]
    check(linked.frame(addr)["range"] == size, "linked probe extent")
    check(uc.same_code(*obj.body(section, 0, size), linked.body(addr, size)), "linked probe text")
    if control != "boundary":
        # The locally linked caller must actually route to the adapter under test.
        def destination(site, indirect):
            field = site + (2 if indirect else 1)
            dst = field + 4 + struct.unpack("<i", linked.body(field, 4))[0]
            return linked.slots[dst] if indirect else linked.names[dst]
        quote = destination(addr+0x157, True)
        check(quote.endswith("2px5quote"), "linked adapter")
        adjustment = destination(linked.symbols[quote]+0x41, False)
        check("10adjustment" in adjustment, "linked pricing")
        for pc in [0x12b, 0x16a]:
            check("funding_premium6impact" in destination(linked.symbols[adjustment]+pc, True),
                  "linked book walk")
    return objects, name, symbol, section, code


def cases():
    # Each row is oracle, final bid price, ask price, optional one-lot initial bid.
    # A zero price encodes an empty side. Six decimals, default target 300.
    table = [(100, 125, 125), (200, 0, 100), (0, 100, 100), (100, 25, 25),
             (2**64-1, 100, 0), (100, 200, 250), (100, 75, 125), (100, 100, 100), (100, 140, 100, 120)]
    probes = [
        ("empty", 0, 0, 0, [], [], []),
        ("skip_before_bounds", 0, 0, 0, [], [10000, 2**64-1], [10000, 2**64-1]),
        ("both_oob", 0, 0, 0, [], [], [10000]),
        ("book_equal", 1, 2, 0, [], [], [10001]),
        ("oracle_equal", 2, 1, 0, [], [], [10001]),
        ("last_row", 8, 8, 0, [], [], [10007]),
        ("full_key", 8, 8, 0, [5], [0, 1, 3, 5], [10000, 10005, 10001]),
        ("modes", 8, 8, 1, [10005], [], [10005, 10006, 10003]),
        ("midpoint", 8, 8, 0, [10005], [], [10005, 10006, 10003]),
        ("missing", 8, 8, 0, [], [], [10001, 10002, 10004]),
        ("prefix_then_oracle", 8, 2, 0, [], [], [10000, 10001, 10002]),
        ("tree", 8, 8, 0, [], list(range(9990, 10006)), list(range(9998, 10008))),
        ("repeat_growth", 8, 8, 0, [], [10002], [10007, 10003, 10002, 10005, 10001, 10000]*8),
    ]
    for label, index in [("first", 1), ("second", 4), ("reference", 2), ("present-zero", 7)]:
        probes.append((label, 9, 9, 0, [], [], [10008, 10007, 10000+index]*2))
    lines, expected = [], []
    def csv(xs):
        return ",".join(map(str, xs)) or "-"
    for name, nb, no, mode, atten, skip, ids in probes:
        lines.append(" ".join([name, "1", str(nb), str(no), str(mode), csv(atten),
                               csv(skip), csv(ids), *map(csv, table)]))
        rows = []
        for asset in ids:
            if asset in skip:
                continue
            index = asset % 10000
            if index >= min(nb, no):
                rows = ["panic-1" if index >= nb else "panic-2"]
                break
            word, a, b, *initial = table[index]
            def impact(last_price, previous):
                if not last_price or previous+16*last_price < 300:
                    return 0
                units = (300-previous)//last_price
                total = units+bool(previous)
                return (previous + units*last_price)//total if total else 0
            a, b = impact(a, sum(initial)), impact(b, 0)
            if not min(word, a, b):
                tag, bits = 1, word
            else:
                # Both arithmetic branches on finite integer inputs, no scaled rounding here.
                frac = ((max(a-word, 0)-max(word-b, 0))/word if mode
                        else (a+b)/(2*word)-1)
                frac /= 100 if asset in atten else 1
                tag, bits = 0, struct.unpack("<Q", struct.pack("<d", min(.5, max(-.5, frac))))[0]
            rows.append(f"{asset}/{tag}/{bits:016x}")
        expected.append(" ".join([name, *rows]))
    return "\n".join(lines)+"\n", "\n".join(expected)+"\n"


def read_location(image, dest):
    start = image._offset(".data.rel.ro", dest)
    n, line, column = struct.unpack_from("<QII", image.data, start+8)
    path_va = int(image.slots[dest], 16)
    pos = image._offset(".rodata", path_va)
    filename = image.data[pos:pos+n].decode().split("z_vendor/")[-1]
    return [filename, line, column]


def source_location(objects, o, sym):
    _, _, idx, pos, _ = o.syms[sym]
    if not idx:
        (o, idx, pos), = [(x, sh, at) for x in objects.values()
                          for n, kind, sh, at, size in x.syms
                          if kind == 1 and size == 24 and sh and x.text(n) == o.symbol(sym)]
    kind, path, add = o.relocations(idx)[pos]
    check(kind == 1, "absolute source path")
    _, _, sh, start, _ = o.syms[path]
    n, line, column = struct.unpack_from("<QII", o.section(idx), pos+8)
    return [o.section(sh)[start+add:start+add+n].decode(), line, column]


def focused(image):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    evidence = {}
    for base, end, selected in [
        (0x59621c0, 0x5962224, [0x59621ca, 0x59621cd, 0x59621d1, 0x59621d5, 0x59621db,
                                 0x59621ec, 0x5962209]),
        (0x2a03d80, 0x2a03ea9, [0x2a03e16, 0x2a03e5b]),
        (0x29f9d30, 0x29fa058, [0x29f9d8b, 0x29f9d9f, 0x29f9daa, 0x29f9f86]),
        (VA, END, [0x24e5e85, 0x24e5e89, 0x24e5e8e, 0x24e5e92, 0x24e5e9c, 0x24e5ea3,
                   0x24e5ed6, 0x24e5ed9, 0x24e5eed, 0x24e5d95, 0x24e5db5, 0x24e5dff, 0x24e5e11, 0x24e5e22, 0x24e5e4c,
                   0x24e5e57, 0x24e5e5f, 0x24e5e65, 0x24e5e6a, 0x24e5e6c, 0x24e5e80,
                   0x24e5ec1, 0x24e5ec5, 0x24e5ed0]),
        (0x44d9060, 0x44d9504, [0x44d9119, 0x44d9127, 0x44d9129,
                                0x44d91c1, 0x44d91d7, 0x44d91ec, 0x44d91f4, 0x44d9201, 0x44d9206, 0x44d9208,
                                0x44d920e, 0x44d9211, 0x44d92f2, 0x44d9217, 0x44d921f, 0x44d945b, 0x44d945f,
                                0x44d9463, 0x44d946c]),
    ]:
        check(image.fdes[base]["end"] == end, "FDE")
        ins = {i.address: i for i in cs.disasm(image.body(base, end-base), base)}
        check(sum(i.size for i in ins.values()) == end-base, "full decode")
        if base == VA:
            check(len(ins) == 165, "fold count")
            for i in ins.values():
                if i.group(capstone.CS_GRP_JUMP):
                    check(i.operands[0].imm in ins, "fold branch")
        for pc in selected:
            i = ins[pc]
            evidence[hex(pc)] = [bytes(i.bytes).hex(), i.mnemonic, i.op_str]
    for call, dest in [(0x2a03e16, 0x29f9d30), (0x29f9d9f, VA), (0x29f9daa, 0x229ba90)]:
        check(evidence[hex(call)][1:] == ["call", hex(dest)], "direct edge")
    for site, loc, line, col in [(0x2a03e5b, 0x6444098, 197, 9), (0x29f9f86, 0x6445198, 221, 35)]:
        raw = bytes.fromhex(evidence[hex(site)][0])
        check(site+7+struct.unpack_from("<i", raw, 3)[0] == loc, "Vec Location pointer")
        check(read_location(image, loc) == ["rayon/src/vec.rs", line, col], "Vec Location")
    check(evidence["0x24e5e5f"][2] == "qword ptr [rsp + 0x18], 0", "return slot +8")
    check(evidence["0x44d9208"][2] == "r12d, 8" and
          evidence["0x44d946c"][2] == "qword ptr [rdi + r12], rcx", "absent store")
    for call in (0x44d91ec, 0x44d9201):
        check(evidence[hex(call)][1:] == ["call", "0x46a6370"], "impact target")
    check(image.fdes[0x46a6370]["end"] == 0x46a685c, "impact FDE")
    for pc, mnemonic, operands in [
        (0x59621d1, "cmp", "rax, 5"), (0x59621d5, "mov", "r14d, 4"),
        (0x59621db, "cmovae", "r14, rax"), (0x5962209, "mov", "qword ptr [rbx], r14"),
        (0x44d9119, "mov", "r12d, 8"), (0x44d9127, "xor", "ecx, ecx"),
        (0x44d9129, "jmp", "0x44d946c"), (0x44d9206, "xor", "ecx, ecx"),
        (0x44d9211, "je", "0x44d92ed"), (0x44d92f2, "jmp", "0x44d946c"),
        (0x44d921f, "je", "0x44d946c"), (0x44d9463, "mov", "r12d, 0x10"),
        (0x24e5e6a, "je", "0x24e5e80"), (0x24e5e80, "mov", "qword ptr [rsp + 8], r13"),
    ]:
        check(evidence[hex(pc)][1:] == [mnemonic, operands], f"path at {pc:#x}")
    return evidence


def unwind(image, o, sh, prior):
    frame = o.frame(sh, 0)
    check(not uc.differences(frame, image.frame(VA)), "complete frame fields")
    eh, pos, end, (cie, _), at = o._sites[sh, 0]
    fde = o.section(eh)[pos:end]
    rel = o.relocations(eh)
    check({p-pos for p in rel if pos <= p < end} == {8, 17} and
          o.place(rel[pos+8]) == (sh, 0) and pos+4-struct.unpack_from("<I", fde, 4)[0] == at,
          "source initial PC and CIE")
    table, off = o.place(rel[pos+17])
    check(off == 0 and not o.relocations(table) and o.section(table) == frame["lsda"] + bytes(3),
          "LSDA link")
    check(frame["lsda"].hex() == prior["lsda_hex"], "five LSDA rows")
    slot, field = o.place(rel[at+19])
    kind, sym, add = o.relocations(slot)[field]
    check((kind, o.symbol(sym), add) == (1, "rust_eh_personality", 0), "personality")
    c, f, t = 0x103d604, 0x111a3e4, 0x222a00
    check(image.fdes[VA] == dict(start=VA, end=END, fde=f, cie=c, lsda=t), "frame addresses")
    pc, pf = bytearray(cie), bytearray(fde)
    check(image.slots[0x64efa28] == "rust_eh_personality", "personality slot")
    struct.pack_into("<i", pc, 19, 0x64efa28-c-19)
    for p, delta in [(4, f+4-c), (8, VA-f-8), (17, t-f-17)]:
        struct.pack_into("<i", pf, p, delta)
    check(pc == image._record_bytes(c) and pf == image._record_bytes(f), "placed unwind")
    return dict(addresses=image.fdes[VA], source_cie=cie.hex(), placed_cie=pc.hex(),
                source_fde=fde.hex(), placed_fde=pf.hex(), lsda=frame["lsda"].hex(),
                sites=frame["sites"])


def relas(o, sh):
    return [dict(offset=p, kind=k, addend=a, width=4, symbol=o.symbol(s))
            for p, (k, s, a) in sorted(o.relocations(sh).items())]


def place(code, rows):
    placed = bytearray(code)
    for row in rows:
        p = row["offset"]
        struct.pack_into("<i", placed, p, row["destination"] + row["addend"] - VA - p)
    return bytes(placed)


def compare(image, built, prior):
    objects, name, symbol, sh, code = built
    o = objects[name]
    rows = relas(o, sh)
    bindings = [(0x159, 9, "5quote"), (0x1a5, 9, "8grow_one"),
                (0x220, 2, "fold.rs"), (0x226, 9, "panic_bounds_check"),
                (0x22f, 2, "px.rs"), (0x235, 9, "panic_bounds_check"),
                (0x27b, 9, "_rjem_sdallocx"), (0x283, 4, "_Unwind_Resume")]
    locs = {"fold.rs": (0x6437528, ["l1/src/books.rs", 14, 16]),
            "px.rs": (0x6431400, ["l1/src/clearinghouse/oracle/oracle.rs", 438, 18])}
    calls = iter(prior["calls"])
    for r, (p, k, role) in zip(rows, bindings, strict=True):
        check((r["offset"], r["kind"], r["addend"]) == (p, k, -4) and
              code[p:p+4] == bytes(4), "actual RELA")
        if k == 2:
            dest, loc = locs[role]
            source = source_location(objects, o, o.relocations(sh)[p][1])
            check(source[0] == str(P/role) and read_location(image, dest) == loc,
                  "bound diagnostic role")
            r.update(source_location=source, target_location=loc)
        else:
            old = next(calls)
            check(role in r["symbol"] and int(old["site"], 16) == VA+p-(2 if k == 9 else 1),
                  "call binding")
            dest = int(old["slot" if k == 9 else "target"], 16)
            if k == 9:
                check(image.slots[dest] == old["target"], "GOT RELATIVE")
            else:
                start = image._offset(".plt", dest)
                slot = dest+6+struct.unpack_from("<i", image.data, start+2)[0]
                names = list(image._symtab(".dynsym", ".dynstr"))
                sec = image.secs[".rela.plt"]
                jump = image.data[sec["offset"]:sec["offset"]+sec["size"]]
                check(image.data[start:start+2] == b"\xff\x25" and
                      [(a & 0xffffffff, names[a >> 32][0], b) for va, a, b in
                       struct.iter_unpack("<QQq", jump) if va == slot] == [(7, role, 0)], "PLT")
            r.update(callee=old["target"], landing=old["landing"])
        r["destination"] = dest
    target = image.body(VA, END-VA)
    stats = bp.compare(code, target, rows)
    check(stats["relocation_qualified"] and not stats["raw_equal"], "raw verdict")
    placed = place(code, rows)
    check(placed == target, "unmasked placed text")
    for r in rows:
        moved = [dict(x, destination=x["destination"]+8) if x is r else x for x in rows]
        check(place(code, moved) != target, "shifted operand")
    fixed = set(range(len(code))) - {r["offset"]+i for r in rows for i in range(4)}
    for i in fixed:
        mutant = bytearray(code)
        mutant[i] ^= 1
        check(bp.compare(mutant, target, rows)["non_relocation_difference_offsets"] == [i],
              "fixed byte corruption")
    return dict(id=ID, start=VA, end=END, source_offset=0, source_body_sha256=sha(code),
                target_body_sha256=sha(target), placed_body_sha256=sha(placed),
                target_hex=target.hex(), source_hex=code.hex(), placed_hex=placed.hex(),
                symbol=symbol, object=name, object_sha256=sha(o.data), relocations=rows,
                **stats, unwind=unwind(image, o, sh, prior),
                fixed_byte_mutations=len(fixed), shifted_operands=len(rows))


def adapter(built, wrong):
    """Check both sides of the call, including the absence-only write in the Rust producer."""
    objects, _, _, _, code = built
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def extract(fragment):
        (obj, sh, size, sym), = [(obj, i, n, sym) for obj in objects.values()
                                for names, i, offset, n in obj.functions() for sym in names
                                if not offset and fragment in sym]
        body = obj.section(sh)
        ins = {i.address: i for i in md.disasm(body, 0)}
        check(size == len(body) == sum(i.size for i in ins.values()) == obj.frame(sh, 0)["range"],
              "producer STT_FUNC and FDE")
        return ins, dict(symbol=sym, bytes=size, raw=body.hex(), sha256=sha(body),
                         relocations=relas(obj, sh))

    q, quote = extract("2px5quote")
    a, adjustment = extract("10adjustment")
    check(quote["relocations"][0]["symbol"] == adjustment["symbol"], "adjustment object edge")
    check([r["offset"] for r in adjustment["relocations"] if "6impact" in r["symbol"]] ==
          [0x12d, 0x16c], "two impact calls")
    check(a[0xfa].op_str == "r14, qword ptr [r9 + 0x148]" and
          a[0x101].op_str.endswith("[r8 + 0xa8]") and a[0x141].op_str.endswith("[rbp + 0xc8]"),
          "impact arguments")
    # The logical Adjustment uses its last word as the niche. Follow the actual
    # zero branch to verify which word the adapter writes to the caller.
    check(q[8].op_str == "rbx, rdi" and q[0x46].op_str.endswith("[rsp + 0x10]") and
          q[0x4b].mnemonic == "test" and q[0x4e].mnemonic == "je", "logical absent branch")
    jump = q[0x4e].operands[0].imm
    if wrong:
        check(q[0x46].op_str.startswith("rax,") and q[0x4b].op_str == "rax, rax", "zero side")
    else:
        check(q[0x46].op_str.startswith("rcx,") and q[0x4b].op_str == "rcx, rcx" and
              q[jump].mnemonic == "xor" and q[jump].op_str == "eax, eax", "absence translation")
        jump += q[jump].size
    store = q[jump]
    check(store.mnemonic == "mov" and store.op_str.endswith("], rax") and
          store.op_str.startswith("qword ptr [rbx + ") and q[jump+store.size].op_str == "rax, rbx",
          "absence-only return store")
    writer = store.operands[0].mem.disp
    caller = {i.address: i for i in md.disasm(code, 0)}
    reader = caller[0x15f].operands[0].mem.disp - caller[0x14c].operands[1].mem.disp
    check(reader == writer == (16 if wrong else 8), "paired read/write")
    return dict(marker=reader, absent_store=hex(jump), quote=quote, adjustment=adjustment)


def reuse(d, expected, image):
    """Prove stack-slot reuse for a kept, no-grow append and the following kept asset."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    x = {i.address: i for i in md.disasm(image.body(VA, END-VA), VA)}
    stores = {0x24e5e89: "xmmword ptr [rsp + 0x10], xmm0",
              0x24e5e92: "qword ptr [rsp + 0x20], r13",
              0x24e5ed9: "qword ptr [rsp + 0x40], r13"}
    check(all(x[pc].op_str == op for pc, op in stores.items()) and
          x[0x24e5ed6].mnemonic == "inc" and x[0x24e5ed6].op_str == "r13", "vector slots")
    # Empty skip tree, both indices in range, prior append had spare capacity.
    taken = {0x24e5e9c: 0x24e5ea9, 0x24e5eed: 0x24e5d42, 0x24e5d79: 0x24e5de0}
    pc, path = 0x24e5e97, []
    while pc != 0x24e5e57:
        i = x[pc]
        check(pc not in path and i.mnemonic != "call", "single normal path")
        path.append(pc)
        for op in i.operands:
            if (op.type == capstone.x86.X86_OP_MEM and op.access & capstone.CS_AC_WRITE
                    and op.mem.base == capstone.x86.X86_REG_RSP):
                check(op.mem.disp >= 0x28 or op.mem.disp + op.size <= 0x10, "scratch overwritten")
        if pc in taken:
            check(i.group(capstone.CS_GRP_JUMP) and i.operands[0].imm == taken[pc], "selected edge")
            pc = taken[pc]
        else:
            check(i.mnemonic != "jmp", "unexpected unconditional branch")
            pc += i.size
    check(set(taken) <= set(path), "incomplete path")
    invoke(["rustc", "+1.95.0", "--edition=2021", "-O", str(P/"reuse.rs"),
            "--extern", f"node115_funding_premium={d}/libnode115_funding_premium.rlib",
            "--out-dir", str(d)])
    output = invoke([str(d/"reuse")], capture_output=True).stdout
    predictions = {line.split()[0]: line.split()[1:] for line in expected.splitlines()}
    failures, logs = {}, output.splitlines()
    check(len(logs) == 12, "four three-asset sequences")
    for i, line in enumerate(logs):
        case, *values = line.split()
        key, oracle, cap, old_len, payload, first, second, tag, bits = map(int, values)
        check(predictions[case][i % 3] == f"{key}/{tag}/{bits:016x}", "writer to fold")
        if i % 3 == 0:
            check((first, second) == (130, 100), "partial fill")
        if i % 3 == 2:
            check((cap, old_len) == (4, 1), "scratch before third")
            if case == "present-zero":
                check((payload, first, second, tag) == (0, 100, 100, 0), "present zero")
            else:
                check((payload, first, second, tag, bits) == (4, 0, 1, 1, oracle), "absent write")
                # Read the initialized target-layout buffer with the alternative +16 consumer.
                stale = (0, payload) if second else (1, oracle)
                check(stale != (tag, bits), "mixed ABI missed")
                failures[case] = dict(expected=[tag, bits], wrong=list(stale))
    check(len(failures) == 3, "stale reads")
    return dict(path=list(map(hex, path)), output=logs, mismatches=failures)


def main():
    print(P.name, "lalalune/hyperliquid-source #3916", BASE)
    print("python3 -B", P/"verify.py")
    data = Path(uc.TARGET).read_bytes()
    check(sha(data) == SHA, "wrong node")
    print(uc.TARGET, SHA)
    prior = json.loads(PRIOR.read_text())
    check(prior["target_sha256"] == SHA, "historical target")
    image = uc.Image(data, uc.TARGET_NAMES)
    edges = focused(image)
    old = json.loads((OLD/"records.json").read_text())["records"][0]
    check(old["id"] == ID and old["built_bytes"] == 636 and old["source_offset"] == 0 and
          old["target_body_sha256"] == sha(image.body(VA, END-VA)) == prior["body_sha256"] and
          sha((OLD/"bodies.bin").read_bytes()[:636]) == old["source_body_sha256"], "prior fold")
    # Intervening RE-007-risk-mark-115 at 9187f499dda715457fd504e31bae0d12a50c0d61.
    registered_hash = "a5ff5de1519cd14309e94f98ec91c6b5459b909cc8afcf270ab38993609ed9e1"
    version = prepare()
    files = [M/"Cargo.toml", M/"Cargo.lock", M/"px/src/pricing.rs", V/"vec.rs",
             V/"iter/filter_map.rs", V/"iter/extend.rs", V/"iter/plumbing/mod.rs",
             P/"px.rs", P/"fold.rs", P/"fixtures.rs", P/"reuse.rs", PRIOR,
             Path("src/node115-funding-premium/lib.rs"), Path("src/node115-funding-premium/output.rs")]
    inputs = {str(f): sha(f.read_bytes()) for f in files}
    stdin, expected = cases()
    controls = {}
    for trial in ["first", "second", "niche", "boundary"]:
        with tempfile.TemporaryDirectory(dir=W) as tmp:
            d = Path(tmp)
            built = build(d, trial)
            objects, name, symbol, sh, code = built
            result = invoke([str(d/"fold")], input=stdin, capture_output=True)
            check(not result.stderr and result.stdout == expected, trial+" fixture disagreement")
            print(trial, len(code), sha(code), "fixtures", len(expected.splitlines()))
            if trial != "boundary":
                detail = adapter(built, trial == "niche")
            if trial in ("first", "second"):
                check(sha(code) == registered_hash, "prior caller must be preserved")
                current = compare(image, built, prior)
                current["pricing_edge"] = detail
                current["scratch"] = reuse(d, expected, image)
                hashes = {n: sha(o.data) for n, o in objects.items()}
                if trial == "first":
                    report, objhashes, raw = current, hashes, code
                else:
                    check(current == report and hashes == objhashes and code == raw, "repeat builds")
                continue
            obj = objects[name]
            fields = relas(obj, sh)
            frame = obj.frame(sh, 0)
            controls[trial] = dict(bytes=len(code), raw_hex=code.hex(), sha256=sha(code),
                                   lsda=frame["lsda"].hex(), sites=frame["sites"],
                                   relocations=fields, functional_cases_pass=True)
            if trial == "niche":
                bad = bp.compare(code, image.body(VA, END-VA), fields)
                check(bad["non_relocation_difference_offsets"] == [0x163] and code[0x163] == 32,
                      "expected +16 marker")
                controls[trial]["comparison"] = bad
                controls[trial]["pricing_edge"] = detail
            else:
                check(len(code) == 649 and len(frame["sites"]) == 4 and
                      sum("panic_bounds_check" in r["symbol"] for r in fields) == 1,
                      "expected merged panic")
    check(controls["niche"]["pricing_edge"]["marker"] != report["pricing_edge"]["marker"],
          "crossed ABI control")
    records = dict(work_item=P.name, issue=3916, base=BASE, target=SHA, compiler=version,
                   flags=FLAGS, inputs=inputs, previous=old, records=[report], edges=edges,
                   prior_registered_caller=registered_hash, new_windows=0,
                   target_pricing=dict(start=0x44d9060, end=0x44d9504,
                                       body_sha256=sha(image.body(0x44d9060, 1188))),
                   controls=controls, repeated_objects=len(objhashes), fixture_input=stdin,
                   fixture_output=expected)
    def encode(x):
        return (json.dumps(x, indent=2)+"\n").encode()
    payload = encode(records)
    print("saved scratch", report["scratch"]["mismatches"])
    print("pricing adapter and caller markers", report["pricing_edge"]["marker"],
          "two-NonZero control", controls["niche"]["pricing_edge"]["marker"])
    print(expected, end="")
    print("identical objects", len(objhashes), "raw", report["raw_equal_bytes"],
          "outside RELA", report["equal_non_relocation_bytes"], "placed", len(raw))
    print("615 fixed-byte flips, 8 shifted destinations and 2 compiled controls rejected")
    print("FDE 84 B and shared CIE 32 B placed, LSDA 33 B raw")
    (W/"records.json").write_bytes(payload)
    if sys.argv[1:] != ["--emit"]:
        # Hashed symbol names and object digests depend on the checkout path (Cargo
        # path-dependency metadata); every other field, including source bytes, must reproduce.
        check(stable(json.loads((P/"records.json").read_bytes(), object_pairs_hook=_strict_object_pairs_216_2234)) == stable(json.loads(payload)),
              "records.json drift")
    print("PASS 0x24e5e57 -> 0x44d9060 return ABI, prior fold retained, zero new windows")


if __name__ == "__main__":
    main()
