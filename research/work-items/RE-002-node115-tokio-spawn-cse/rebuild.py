"""RE-002 #11389. Tokio spawn after whole-module common subexpression elimination."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = HERE.parent / "RE-002-i3929-harness-same-extent-wave2"
SPAWN = "_ZN5tokio4task5spawn5spawn17h"
SIZES = {0x15C96A0: 152, 0x15C98C0: 192, 0x15CA0B0: 648, 0x15CA2D0: 120,
         0x15CA570: 232, 0x15CAC30: 120, 0x15CAED0: 648}
LENGTHS = {80: (679, 678), 120: (673, 663), 152: (522, 537), 192: (522, 537),
           232: (522, 537), 648: (522, 537)}


def check(flag, message):
    if not flag:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def check_geps(ir, names, count):
    for symbol in names.values():
        body = next(s for s in ir.split("\ndefine ") if "@" + symbol + "(" in s.splitlines()[0])
        body = body.split("\n}", 1)[0]
        fields = re.findall(r"\s+(%\d+) = getelementptr inbounds nuw i8, ptr (%\d+), i64 16\n", body)
        copies = [s for s in body.splitlines() if "@llvm.memcpy." in s]
        sizes = Counter()
        for value, start in fields:
            # Only the closure field used in a copy, excluding the scheduler handle.
            if any(value + "," in line for line in copies):
                sizes[start] += 1
        check(list(sizes.values()) == [count], "future address computation")


def compile_probe(build, tmp):
    h = build / "harness"
    check(digest((h / "Cargo.lock").read_bytes()) ==
          "46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3", "wrong P01 lock")
    deps = build / "target/release/deps"
    tokio, = sorted(deps.glob("libtokio-*.rlib"))
    jem, = sorted(deps.glob("libtikv_jemallocator-*.rlib"))
    subprocess.run(["rustc", "+1.95.0", "--crate-name", "spawn_probe", "--edition", "2021",
                    "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=12", "--emit=link",
                    "-Clto=thin", "-Csave-temps", "--out-dir", tmp, "-L", f"dependency={deps}",
                    "--extern", f"tokio={tokio}", "--extern", f"tikv_jemallocator={jem}",
                    HERE / "probe.rs"], check=True)
    # Select by definitions in compiler output, before opening the target ELF.
    modules = []
    for bc in sorted(tmp.glob("spawn_probe.spawn_probe.*.rcgu.thin-lto-after-pm.bc")):
        obj = bc.with_name(bc.name.removesuffix(".thin-lto-after-pm.bc") + ".o")
        if sections(obj):
            modules.append((bc, obj))
    (bc, obj), = modules
    ir = subprocess.check_output(["llvm-dis", "-o", "-", bc], text=True)
    names = {}
    for line in ir.splitlines():
        if line.startswith("define ") and "@" + SPAWN in line:
            key = line.split("@", 1)[1].split("(", 1)[0]
            n = int(re.search(r"dereferenceable\((\d+)\)", line)[1])
            check(n not in names, "two definitions for one payload")
            names[n] = key
    check(names.keys() == LENGTHS.keys(), "payload sizes")
    check_geps(ir, names, 2)
    raw = sections(obj)
    lowered = {}
    for passes in ("no-op-module", "early-cse", "gvn"):
        output = tmp / (passes + ".o")
        subprocess.run(["opt", "-passes=" + passes, bc, "-o", tmp / "stage.bc"], check=True)
        if passes != "no-op-module":
            check_geps(subprocess.check_output(["llvm-dis", "-o", "-", tmp / "stage.bc"], text=True), names, 1)
        subprocess.run(["llc", "-O3", "-filetype=obj", "-trap-unreachable", "-no-trap-after-noreturn",
                        "-x86-relax-relocations=false", "-relocation-model=pic", "-function-sections",
                        "-data-sections", "-o", output, tmp / "stage.bc"], check=True)
        lowered[passes] = sections(output)
    check(raw == lowered["no-op-module"], "no-op changed spawn sections")
    final = lowered["early-cse"]
    check(final == lowered["gvn"], "GVN disagrees")
    controls = []
    for n, symbol in sorted(names.items()):
        a, b = raw[symbol][0], final[symbol][0]
        check((len(a), len(b)) == LENGTHS[n], "length control")
        controls.append(dict(future_bytes=n, symbol=symbol, before_bytes=len(a), after_bytes=len(b),
                             before_sha256=digest(a), after_sha256=digest(b)))
        print("future", n, "rustc and no-op", len(a), "early-cse and gvn", len(b))
    return controls, {n: final[key] for n, key in names.items()}


def sections(path):
    elf = ELFFile(BytesIO(path.read_bytes()))
    syms = elf.get_section_by_name(".symtab")
    if syms is None:
        return {}
    reloc = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    result = {}
    for sym in syms.iter_symbols():
        i = sym["st_shndx"]
        if not sym.name.startswith(SPAWN) or not isinstance(i, int):
            continue
        sec = elf.get_section(i)
        check(sym["st_info"]["type"] == "STT_FUNC" and sym["st_value"] == 0 and
              sym["st_size"] == sec.data_size and sec.name == ".text." + sym.name, "function extent")
        fields = []
        for entry in reloc[i].iter_relocations():
            ref = syms.get_symbol(entry["r_info_sym"])
            name = ref.name or elf.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            f = dict(offset=entry["r_offset"], width=4, kind=entry["r_info_type"], addend=entry["r_addend"])
            if f["kind"] == 22:
                f["relaxation"] = "gottpoff-ie-le"
            check(f["addend"] == -4 and sec.data()[f["offset"]:f["offset"]+4] == bytes(4), "nonzero field")
            fields.append((f, name.split(".llvm.")[0]))
        result[sym.name] = sec.data(), fields
    return result


def bindings(elf):
    rela = elf.get_section_by_name(".rela.dyn")
    got = {a: d for a, kind, d in struct.iter_unpack("<QQq", rela.data()) if kind == 8}
    dyn = elf.get_section_by_name(".dynsym")
    slot, = [x["r_offset"] for x in rela.iter_relocations() if x["r_info_type"] == 6
             and dyn.get_symbol(x["r_info_sym"]).name == "memcpy"]
    plt = elf.get_section_by_name(".plt")
    unwind, = [x["r_offset"] for x in elf.get_section_by_name(".rela.plt").iter_relocations()
               if dyn.get_symbol(x["r_info_sym"]).name == "_Unwind_Resume"]
    stubs = [plt["sh_addr"] + i for i in range(0, plt.data_size, 16)
             if plt.data()[i:i+2] == b"\xff\x25" and
             plt["sh_addr"] + i + 6 + struct.unpack_from("<i", plt.data(), i+2)[0] == unwind]
    check(stubs == [0x63F0A50] and slot == 0x64DF508, "imports")
    sections = {s.name: (s["sh_addr"], s.data()) for s in elf.iter_sections()
                if s.name in (".rodata", ".data", ".data.rel.ro")}

    def data(section, addr, length):
        base, raw = sections[section]
        off = addr - base
        check(0 <= off <= len(raw) - length, "data range")
        return raw[off:off+length]

    check(data(".data", got[0x64E16C0], 8) == struct.pack("<Q", 1), "initial task id")
    check(data(".rodata", 0x43B857, 2) == b"\xc0\0", "format bytes")
    locations = {}
    for addr, suffix, line, col in [(0x6400078, "scheduler/multi_thread/handle.rs", 65, 9),
                                     (0x6400060, "scheduler/mod.rs", 158, 45),
                                     (0x6400A18, "context/current.rs", 41, 53)]:
        _, n, x, y = struct.unpack("<QQII", data(".data.rel.ro", addr, 24))
        check((x, y) == (line, col) and data(".rodata", got[addr], n).rstrip(b"\0").endswith(
            b"/tokio/src/runtime/" + suffix.encode()), "location")
        locations[hex(addr)] = dict(source_suffix=suffix, line=line, column=col)
    return got, locations


def targets(base, code, fields, starts, got):
    rows = []
    for f, name in fields:
        n, k = f["offset"], f["kind"]
        value, = struct.unpack_from("<i", code, n)
        if k == 22:
            check("context7CONTEXT" in name and value == -0x1130, "TLS context")
            rows.append(dict(symbol=name, tp_offset=value))
            continue
        ref = base + n + 4 + value
        dest = got[ref] if k == 9 and name != "memcpy" else ref
        if k == 4:
            check((name == "_Unwind_Resume" and dest == 0x63F0A50) or
                  (dest in starts and any(tag in name for tag in ("spawn_inner", "bind_new_task",
                                                                    "current_thread6Handle5spawn"))), "PLT32")
        elif k == 9:
            aliases = {0x64E16C0: "NEXT_ID", 0x64DF508: "memcpy", 0x64E16C8: "TryCurrentError",
                       0x64DF6B8: "panic_fmt", 0x64E0510: "register", 0x64E1090: "panic_already_mutably_borrowed",
                       0x64DF4C0: "panic_in_cleanup"}
            check(aliases[ref] in name and (ref in (0x64E16C0, 0x64DF508) or dest in starts), "GOTPCREL")
        else:
            check(k == 2 and ((ref == 0x15B6CC0 and ref in starts and "eager7destroy" in name) or
                  (ref in (0x43B857, 0x6400078, 0x6400060, 0x6400A18) and name.startswith("anon."))), "PC32")
        rows.append(dict(symbol=name, address=hex(ref), destination=hex(dest)))
    drop = [x for x in rows if "spawn_inner" in x["symbol"]]
    check(len(drop) == 4 and len({x["destination"] for x in drop}) == 1, "repeated drop")
    return rows


def verify_mutations(data, code, fields):
    masked = set()
    for i, field in enumerate(fields):
        n = field["offset"]
        masked.update(range(n, n+4))
        if field["kind"] == 22:
            masked.update(range(n-3, n))
            for pos in range(n-3, n):
                flipped = code[:pos] + bytes([code[pos] ^ 1]) + code[pos+1:]
                try:
                    result = compare(data, flipped, fields)
                except ValueError:
                    continue
                check(not result["relocation_qualified"], "missed TLS rewrite corruption")
        check(not compare(data, code, fields[:i] + fields[i+1:])["relocation_qualified"], "omitted field")
    for i in set(range(len(data))) - masked:
        flipped = data[:i] + bytes([data[i] ^ 1]) + data[i+1:]
        check(not compare(flipped, code, fields)["relocation_qualified"], "literal flip")


def run(controls, candidates):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == TARGET, "wrong #115 ELF")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, fdes, _ = fde_extents(image)
    starts = {f["start"]: f["end"] for f in fdes if f["section"] == ".text"}
    got, loc = bindings(elf)
    old_report = (PRIOR / "census.json").read_bytes()
    old_data = (PRIOR / "bodies.bin").read_bytes()
    check(digest(old_report) == "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2"
          and digest(old_data) == "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0", "wave 2")
    old = {w["start"]: w for w in json.loads(old_report)["records"]}
    rows = []
    pool = bytearray()
    offsets = {}
    totals = Counter()
    for a, n in SIZES.items():
        code = image[a-bias:starts[a]-bias]
        prev, (data, compiler) = old[a], candidates[n]
        fields = [f for f, _ in compiler]
        check(fields == prev["relocations"] and len(code) == len(data), "field or extent drift")
        check(digest(code) == prev["target_body_sha256"], "target drift")
        i = prev["source_offset"]
        prior = old_data[i:i+len(code)]
        check(digest(prior) == prev["source_body_sha256"], "prior source")
        before, after = compare(prior, code, fields), compare(data, code, fields)
        check(after["relocation_qualified"] and not before["relocation_qualified"], "comparison")
        verify_mutations(data, code, fields)
        peers = [(m, other) for m, (other, _) in candidates.items() if m != n and len(other) == len(data)]
        check(all(not compare(b, code, fields)["relocation_qualified"] for _, b in peers), "payload swap")
        if data not in offsets:
            offsets[data] = len(pool)
            pool.extend(data)
        row = dict(id=prev["id"], start=a, end=starts[a], future_bytes=n, target_body_sha256=digest(code),
                   prior_source_sha256=digest(prior), prior=before, source_offset=offsets[data],
                   source_body_sha256=digest(data), comparison=after, relocations=fields,
                   references=targets(a, code, compiler, starts, got))
        rows.append(row)
        totals.update(bytes=len(data), raw_before=before["raw_equal_bytes"], raw_after=after["raw_equal_bytes"],
                      literal_bytes=after["non_relocation_bytes"], fields=len(fields), swaps=len(peers),
                      tls=sum(f["kind"] == 22 for f in fields))
        print(hex(a), n, "bytes in future,", before["raw_equal_bytes"], "->", after["raw_equal_bytes"],
              "of", len(data), "direct,", after["non_relocation_bytes"], "literals")
    check(totals == dict(bytes=4011, raw_before=3092, raw_after=3321, literal_bytes=3306,
                         fields=171, swaps=15, tls=7), "totals")
    print("Rejected 3306 literal flips, 171 field omissions, 21 TLS instruction flips and 15 payload swaps")
    neg = 0x15C94A0
    check(starts[neg] - neg == 511 and len(candidates[80][0]) == 678, "80-byte control")
    print(hex(neg), "remains", len(candidates[80][0]), "vs", starts[neg] - neg)
    report = dict(target_sha256=TARGET, controls=controls, locations=loc, records=rows, totals=totals,
                  holdout=dict(start=neg, end=starts[neg], future_bytes=80,
                               target_sha256=digest(image[neg-bias:starts[neg]-bias])))
    return bytes(pool), json.dumps(report, indent=2, sort_keys=True).encode() + b"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path, help="paired resolver P01 build with the original lock")
    parser.add_argument("--write", action="store_true", help="refresh packet files")
    args = parser.parse_args()
    with TemporaryDirectory() as tmp:
        controls, candidates = compile_probe(args.build.resolve(), Path(tmp))
    bodies, report = run(controls, candidates)
    for name, data in (("bodies.bin", bodies), ("records.json", report)):
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, name + " drift")
        print(digest(data), name)


if __name__ == "__main__":
    main()
