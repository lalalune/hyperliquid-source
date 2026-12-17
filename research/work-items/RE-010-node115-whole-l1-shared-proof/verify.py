"""Static #115 selector -> descriptor -> shim -> dependency comparison."""
import csv
import hashlib
import io
import json
import struct
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SELECT = 0x46a0eb0
TABLE = 0x6492f30
CALLBACKS = dict(recover=0x5c3b530, modexp=0x5c0b080, add=0x46e8790,
                 mul=0x46e7fe0, pair=0x46e87a0, blake=0x5c16650, kzg=0x5c3afb0)
SHIMS = dict(add=0x5c15e20, mul=0x5c16080, pair=0x5c162b0)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe.o"
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "-O",
                        "-C", "panic=abort", "--emit=obj", "probe.rs", "-o", out],
                       cwd=HERE, check=True)
        return out.read_bytes()


def relocations(obj, section):
    tab = obj.get_section_by_name(".rela" + section)
    symbols = obj.get_section(tab["sh_link"])
    for rel in tab.iter_relocations():
        symbol = symbols.get_symbol(rel["r_info_sym"])
        name = symbol.name or obj.get_section(symbol["st_shndx"]).name
        yield rel["r_offset"], rel["r_info_type"], name, rel["r_addend"]


def scope(windows):
    path = HERE.parent / "RE-010-node115-l1-shared-mapped-inventory/inventory.tsv"
    with path.open() as src:
        rows = {(int(r["start_va"], 16), int(r["end_va"], 16)): r
                for r in csv.DictReader(src, delimiter="\t")}
    exact = {(r["start"], r["end"]): r.get("dependency", r["component"]) for r in windows}
    counts = Counter(exact[k] for k in rows if k in exact)
    print("mapped", len(rows), "exact extents", sorted(counts.items()),
          "without exact", len(rows.keys() - exact.keys()),
          "shared outside", sum(v == "l1-shared" and k not in rows for k, v in exact.items()))
    registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    live = registry["windows"]
    for shard in registry["shards"]:
        live.extend(json.loads((ROOT / shard).read_bytes())["windows"])
    live_shared = {(r["start"], r["end"]) for r in live
                   if r["component"] == "l1-shared" and "dependency" not in r}
    print("live shared", len(live_shared), "outside catalogue", len(live_shared - exact.keys()))
    for name in SHIMS:
        va = CALLBACKS[name]
        key = (va, va + len(body(va)))
        require(rows[key]["in_bracket"] == "1", "mapped provenance")
        overlaps = [r["id"] for r in live if r["start"] < key[1] and r["end"] > va]
        print(name, "registry overlaps", overlaps)


def read(section, va, size):
    start, data = sections[section]
    offset = va - start
    require(0 <= offset and offset + size <= len(data), section)
    return data[offset:offset + size]


def body(va):
    # The four leaf FDEs share a zR CIE with pcrel sdata4 initial PCs.
    fde = fdes[va]
    size, back, delta, length, aug = struct.unpack("<IIiII", read(".eh_frame", fde, 20))
    require((size, fde + 4 - back, fde + 8 + delta, aug) ==
            (16, 0xca6ed8, va, 0), "leaf FDE")
    return read(".text", va, length)


def compare(obj, rel, trace=False):
    def log(*args):
        if trace:
            print(*args)

    def linked(name, va, bindings, kind):
        section = ".text." + name
        code = bytearray(obj.get_section_by_name(section).data())
        original = bytes(code)
        seen = set()
        for off, typ, symbol, add in relocations(obj, section):
            require(typ == kind and add == -4 and symbol not in seen, "object relocation")
            seen.add(symbol)
            struct.pack_into("<i", code, off, bindings[symbol] + add - (va + off))
        require(seen == bindings.keys(), "unresolved symbol")
        target = body(va)
        require(code == target, "linked " + name)
        log(name, hex(va), "fde", hex(fdes[va]), "object differences",
            sum(x != y for x, y in zip(original, target)), "linked", len(code), sha(code))
        return list(MD.disasm(target, va))

    records = {}
    for i, (name, callback) in enumerate(CALLBACKS.items()):
        record = TABLE + i * 40
        matches = [s for s in obj.iter_sections() if s.name.startswith(".data.rel.ro.")
                   and list(relocations(obj, s.name)) == [(24, 1, name, 0)]]
        require(len(matches) == 1, "callback symbol")
        section = matches[0]
        records[section.name] = record
        require(section.data() == read(".data.rel.ro", record, 40), "descriptor data")
        require(rel[record + 24] == (8, callback), "callback " + name)
        log("descriptor", hex(record), section.data().hex(), name, hex(callback))

    ins = linked("select", SELECT, records, 2)
    by_pc = {i.address: i for i in ins}
    jumps = [i for i in ins if i.mnemonic == "je"]
    require(len(jumps) == 7 and ins[-1].address + ins[-1].size == SELECT + len(body(SELECT)),
            "selector decode")
    for n, branch in enumerate(jumps):
        arm = by_pc[branch.operands[0].imm]
        record = TABLE + n * 40
        require(arm.mnemonic == "lea" and arm.address + arm.size + arm.disp == record
                and ins[5*n + 1].operands[1].imm == read(".data.rel.ro", record+19, 1)[0] << 24,
                "key to descriptor")
        log("je", hex(branch.address), hex(arm.address), hex(record))

    for name, dest in SHIMS.items():
        # Resolve by catalogued symbol and unique GOT addend, independently of shim bytes.
        row, = [w for w in windows if w["start"] == dest]
        require("bn254" in row["label"] and "run_" + name in row["label"]
                and row["component"] == "foundation" and row["raw_equal"]
                and sha(read(".text", dest, row["bytes"])) == row["target_body_sha256"],
                "dependency binding")
        got, data = sections[".got"]
        slots = [p for p in range(got, got + len(data), 8) if rel.get(p) == (8, dest)]
        require(len(slots) == 1, "unique GOT")
        va = CALLBACKS[name]
        ops = linked(name, va, {"run_" + name: slots[0]}, 9)
        tail = ops[-1]
        require([i.mnemonic for i in ops] == ["mov"] * (3 if name == "pair" else 2) + ["jmp"]
                and tail.address + tail.size == va + len(body(va))
                and tail.address + tail.size + tail.disp == slots[0], "tail CFG")
        log("tail", hex(slots[0]), hex(dest), row["id"], body(va).hex())


if __name__ == "__main__":
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(raw) == DIGEST, "target")
    print("RE-010 #3914 node #115", DIGEST, "python3", HERE.relative_to(ROOT) / "verify.py")
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    elf = ELFFile(io.BytesIO(raw))
    sections = {s.name: (s["sh_addr"], s.data()) for s in elf.iter_sections()
                if s.name in (".got", ".text", ".eh_frame", ".data.rel.ro")}
    require(read(".eh_frame", 0xca6ed8, 17).hex() == "1400000000000000017a5200017810011b", "CIE")
    fdes = {SELECT: 0xef38d0, CALLBACKS["add"]: 0xef7894,
            CALLBACKS["mul"]: 0xef7880, CALLBACKS["pair"]: 0xef78a8}
    rel = {}
    got, got_data = sections[".got"]
    for p, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if TABLE <= p < TABLE + 280 or got <= p < got + len(got_data):
            require(p not in rel, "duplicate dynamic relocation")
            rel[p] = (info, value)
    require({p for p in rel if TABLE <= p < TABLE + 280} == set(range(TABLE+24, TABLE+280, 40)),
            "descriptor relocations")
    windows = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
    scope(windows)
    compiled = build()
    require(compiled == build(), "repeat build")
    obj = ELFFile(io.BytesIO(compiled))
    compare(obj, rel, True)
    for a, b, reason in [(TABLE+104, TABLE+144, "callback add"),
                         (0x64eaec0, 0x64eaec8, "linked add")]:
        bad = rel.copy()
        bad[a], bad[b] = bad[b], bad[a]
        try:
            compare(obj, bad)
        except ValueError as err:
            require(str(err) == reason, str(err))
            print("rejected swapped RELA", hex(a), hex(b), reason)
        else:
            raise ValueError("accepted corruption")
