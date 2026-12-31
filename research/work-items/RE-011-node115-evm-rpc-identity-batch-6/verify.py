"""Rebuild the request future destructors and check every call they make in node #115."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEPS = HERE.parent / "RE-011-node115-evm-rpc-identity-batch-4"
SOURCE = ROOT / "src/evm-rpc/src/request_future.rs"
INPUTS = [SOURCE, HERE / "harness.rs", DEPS / "Cargo.toml", DEPS / "Cargo.lock",
          DEPS / "support.rs", DEPS / "records.json"]
MAIN = """#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { model::entry() }
"""
# Source function and the target FDE of its frame destructor.
INNER = [("plain", 0x2df5910), ("owned", 0x2df5ae0),
         ("estimate", 0x2df5cc0), ("simulate", 0x2df5e00)]
OUTER = {"plain": 0x2dd7f30, "owned": 0x2dd71d0, "estimate": 0x2dd7300, "simulate": 0x2dd6bd0}
METHODS = {"simulate": {"eth_call"}, "estimate": {"eth_estimateGas"},
           "owned": {"eth_feeHistory", "eth_getLogs"}}
EXTENSIONS, REQUEST_ID, TABLE = 0x2df9330, 0x2df9080, 0x2a030a0
# Undefined or shared symbols and the only target each may reach.
FIXED = {"_rjem_sdallocx": 0x64df4a0, "drop_slow": 0x64e6eb8, "_Unwind_Resume": 0x63f0a50,
         "panic_in_cleanup": 0x64df4c0}
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census")]
from byte_progress import compare, digest, require, summarize
from census import object_functions
from elf_index import sections
from fde_extents import eh_frame_records
from elftools.elf.elffile import ELFFile
import io


def build():
    cache = ROOT / "work/regdeps"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline", "--locked",
                    "--manifest-path", DEPS / "Cargo.toml", "--target-dir", cache, "-j4"], check=True)
    deps = cache / "release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
             "-C", "codegen-units=16", "-L", f"dependency={deps}",
             "--extern", f"support={cache}/release/libsupport.rlib"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        path = Path(tmp)
        for src in INPUTS[:2]:
            (path / src.name).write_bytes(src.read_bytes())
        (path / "main.rs").write_text(MAIN)
        subprocess.run([*flags, "--crate-type=rlib", "--crate-name=model", "harness.rs"],
                       cwd=path, check=True)
        subprocess.run([*flags, "--extern", f"tikv_jemallocator={alloc}", "--extern",
                        "model=libmodel.rlib", "--crate-name=app", "-C", "lto=thin", "-C",
                        "save-temps", "main.rs", "-o", "app"], cwd=path, check=True)
        found = {}
        for obj in sorted(path.glob("app.model*.rcgu.o")):
            data = obj.read_bytes()
            for names, code, _ in object_functions(data):
                found[names[0]] = (code, references(data, names[0]))
        return found


def references(data, name):
    """Offset, kind, addend and symbol of each relocation in one function section."""
    elf = ELFFile(io.BytesIO(data))
    symbols = elf.get_section_by_name(".symtab")
    symbol, = [s for s in symbols.iter_symbols() if s.name == name
               and s["st_info"]["type"] == "STT_FUNC"]
    section = elf.get_section(symbol["st_shndx"])
    table = elf.get_section_by_name(".rela" + section.name)
    out = []
    for r in table.iter_relocations() if table else []:
        dest = symbols.get_symbol(r["r_info_sym"])
        text = dest.name or elf.get_section(dest["st_shndx"]).name.removeprefix(".text.")
        out.append((r["r_offset"], r["r_info_type"], r["r_addend"], text))
    return out


def measure(code, body, rels):
    result = compare(code, body, rels)
    require(result["relocation_qualified"],
            f"differences {result['non_relocation_difference_offsets'][:12]}")
    return result


def rejected(*args):
    try:
        measure(*args)
    except ValueError:
        return
    raise ValueError("control accepted")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(data) == SHA, "wrong target")
    compiler = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    print(HERE.name, SHA, compiler)
    funcs = build()
    text = next(s for s in sections(data) if s["name"] == ".text")
    fdes = {f["start"]: f for f in eh_frame_records(data)[1]}
    routes = {r["method"]: int(r["drop"], 16)
              for r in json.loads((DEPS / "records.json").read_text())["routes"] if r["tag"]}
    require(len(routes) == 15, "async route count")
    for group, start in OUTER.items():
        named = {m for m, d in routes.items() if d == start}
        require(named == METHODS.get(group, set(routes) - set().union(*METHODS.values())),
                f"methods sharing {start:#x}")

    def unique(test):
        name, = [n for n in funcs if "drop_in_place" in n and test(n)]
        return name

    symbols = {}
    for group, start in INNER:
        symbols[unique(lambda n: f"drop_in_place$LT$model..request_future..{group}$LT$" in n)] = start
    inner = dict(symbols)
    for name, (_, refs) in funcs.items():
        if "drop_in_place$LT$model..request_future..respond$LT$" in name:
            called = [start for *_, t in refs for n, start in inner.items() if t == n]
            require(len(called) == 1, "wrapper calls one handler")
            group = next(g for g, s in INNER if s == called[0])
            symbols[name] = OUTER[group]
    symbols[unique(lambda n: "drop_in_place$LT$core..option..Option$LT$alloc..boxed..Box$LT$std..collections" in n)] = EXTENSIONS
    symbols[unique(lambda n: "drop_in_place$LT$model..Id$GT$" in n)] = REQUEST_ID
    require(len(symbols) == len(set(symbols.values())) == 10, "missing or repeated body")

    def expected(symbol):
        if symbol in symbols:
            return symbols[symbol]
        if "hashbrown..raw..RawTable" in symbol and "drop" in symbol:
            return TABLE
        target, = [va for key, va in FIXED.items() if key in symbol]
        return target

    records, bodies = [], bytearray()
    for name, start in sorted(symbols.items(), key=lambda item: item[1]):
        code, refs = funcs[name]
        end = fdes[start]["end"]
        pos = text["offset"] + start - text["address"]
        body = data[pos:pos + end - start]
        rels = [dict(offset=o, width=4, type=k, addend=a) for o, k, a, _ in refs]
        result = measure(code, body, rels)
        edges = []
        for offset, _, addend, symbol in refs:
            va = start + offset - addend + struct.unpack_from("<i", body, offset)[0]
            require(va == expected(symbol), f"{start:#x}+{offset}: {symbol} reaches {va:#x}")
            edges.append(dict(offset=offset, symbol=symbol, target=hex(va)))
        # State tests and drop flags are literal bytes, so an altered one must fail.
        for changed, masks in [(code[:9] + bytes([code[9] ^ 1]) + code[10:], rels),
                               (code[:-1], rels), (code, rels[1:])]:
            rejected(changed, body, masks)
        first_party = start in inner.values()
        methods = sorted(m for m, d in routes.items() if d == start)
        label = (next(g for g, s in INNER if s == start) + " handler frame drop" if first_party
                 else next((g + " request wrapper drop" for g, s in OUTER.items() if s == start),
                           "extension map drop" if start == EXTENSIONS else "request id drop"))
        records.append(dict(name=name, label=label, start=start, end=end, fde=fdes[start],
                            dependency=None if first_party else "vendored-crates",
                            methods=methods, source_offset=len(bodies),
                            source_body_sha256=digest(code), target_body_sha256=digest(body),
                            relocations=rels, references=edges, comparison=result))
        bodies.extend(code)
        print(hex(start), len(code), "raw", result["raw_equal_bytes"], "qualified",
              result["relocation_qualified"], "edges", len(edges), *methods)
    print("Changed bytes, short extents and missing relocations rejected for all bodies.")
    # Exchanging two handlers leaves every masked byte equal. Only the edge check sees it.
    swapped = {**symbols}
    a, b = (next(n for n, s in inner.items() if s == va) for va in (0x2df5910, 0x2df5ae0))
    swapped[a], swapped[b] = swapped[b], swapped[a]
    wrapper = next(r for r in records if r["start"] == OUTER["plain"])
    require(any(e["symbol"] in swapped and int(e["target"], 16) != swapped[e["symbol"]]
                for e in wrapper["references"]), "swapped handlers accepted")
    print("Exchanged handler edge rejected.")
    totals = summarize([r["comparison"] for r in records])
    print(totals)
    doc = dict(packet=HERE.name, component="evm-rpc", issue=3922, target_sha256=SHA,
               compiler=compiler, inputs={str(p.relative_to(ROOT)): digest(p.read_bytes())
                                          for p in INPUTS}, totals=totals, records=records)
    for name, value in [("records.json", (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()),
                        ("bodies.bin", bytes(bodies))]:
        if args.write:
            (HERE / name).write_bytes(value)
        else:
            require((HERE / name).read_bytes() == value, f"rebuild drift: {name}")


if __name__ == "__main__":
    main()
