"""Offline RE-005 #3907. Invoke from repository root."""
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
work = here.parent
base = work / "RE-008-node115-consensus-bincode-encode-byte-matches"
model = work / "RE-008-node115-consensus-signing"
peers = work / "RE-008-alt-consensus-encode"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
flags = ("rustc +1.95.0 --target=x86_64-unknown-linux-gnu --edition=2021 --crate-type=rlib "
         "--crate-name cs_bincode_enc -C opt-level=3 -C overflow-checks=yes "
         "-C relocation-model=pie -C lto=off --emit=obj -o out.o candidate.rs").split()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def cfg(data, va):
    if not data:
        raise ValueError("cfg requires non-empty code")
    ins = {x: (n, m, op) for x, n, m, op in cs.disasm_lite(data, va)}
    check(sum(n for n, _, _ in ins.values()) == len(data), "decode")
    todo, seen = [va], set()
    while todo:
        x = todo.pop()
        if x in seen:
            continue
        seen.add(x)
        n, m, op = ins[x]
        if m.startswith("j"):
            todo.append(int(op, 16))
        if m not in ("jmp", "ret"):
            todo.append(x + n)
    check(seen == set(ins), "unreachable instructions")
    return {x + 1 - va: int(op, 16) for x, (n, m, op) in ins.items() if m == "call"}


def relocations(obj, sec):
    rela = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rela["sh_link"])
    return [(r["r_offset"], r["r_info_type"], r["r_addend"],
             symbols.get_symbol(r["r_info_sym"]).name) for r in rela.iter_relocations()]


def derive(obj, target):
    # Only disjoint peer evidence is available to the placement step.
    records = json.loads((peers / "linked-comparison.json").read_text())
    check(records["target_sha256"] == digest, "peer target")
    linked = (peers / "linked.bin").read_bytes()
    roles = {"compact": "w_u64_vec", "address": "w_addr20_vec", "word": "w_var_vec"}
    bindings = {}
    for va in (0x5967060, 0x5967d90, 0x4e05ad0):
        row, = [r for r in records["records"] if r["start"] == va]
        body = target(va)
        off = row["source"]["offset"]
        check(linked[off:off+len(body)] == body and row["end"] == va+len(body), "peer bytes")
        sec, = [s for s in obj.iter_sections() if s.name.startswith(".text.")
                and s["sh_size"] == len(body) and sha(s.data()) == row["prior_sha256"]]
        print("peer", hex(va), len(body), sec.name, sha(body))
        if va == 0x4e05ad0:
            check("option..Option" in sec.name, "snapshot")
            bindings[sec.name[6:]] = va
            continue
        fields = {f["offset"]: f for f in row["fields"]}
        calls = cfg(body, va)
        for offset, kind, addend, name in relocations(obj, sec):
            role = fields[offset]["role"]
            if role not in roles:
                continue
            dest = fields[offset]["destination"]
            check((kind, addend) == (4, -4) and roles[role] in name and
                  calls[offset] == dest and bindings.setdefault(name, dest) == dest, "peer conflict")
            print(" anchor", hex(va+offset-1), name, hex(dest), len(target(dest)), sha(target(dest)))
    check(len(bindings) == 4, "incomplete bindings")
    return bindings


def run(tmp):
    path = Path("artifacts/node/115/hl-node")
    image = path.read_bytes()
    check(sha(image) == digest, "image")
    print(digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["ld", "-v"], text=True).strip())
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    fdes = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}
    with path.open("rb") as f:
        text = ELFFile(f).get_section_by_name(".text")
        bias = text["sh_addr"] - text["sh_offset"]

    def target(va):
        return image[va-bias:fdes[va]-bias]

    src = (base / "consensus_encode.rs").read_bytes() + b"\n" + (model / "writers.rs").read_bytes()
    (tmp / "candidate.rs").write_bytes(src)
    print("source", sha(src), " ".join(flags))
    subprocess.run(flags, cwd=tmp, check=True)
    with (tmp / "out.o").open("rb") as stream:
        obj = ELFFile(stream)
        bindings = derive(obj, target)
        rows = json.loads((model / "records.json").read_text())["records"]
        callers = [next(r for r in rows if r["name"] == n) for n in ("write_status", "write_peer")]
        script = "".join(f'"{name}" = {addr};\n' for name, addr in bindings.items())
        script += "SECTIONS {\n"
        for r in callers:
            script += f'.{r["name"]} {r["start"]} : {{ *("{r["section"]}") }}\n'
        (tmp / "link.ld").write_text(script + "/DISCARD/ : { *(*) } }\n")
        subprocess.run(["ld", "-T", "link.ld", "out.o", "-o", "linked"], cwd=tmp, check=True)
        with (tmp / "linked").open("rb") as final:
            elf = ELFFile(final)
            for row in callers:
                verify(obj, elf, row, target(row["start"]), bindings)


def verify(obj, elf, row, native, bindings):
    va = row["start"]
    sec = obj.get_section_by_name(row["section"])
    raw = sec.data()
    result = elf.get_section_by_name("." + row["name"])
    linked = result.data()
    check(result["sh_addr"] == va and sha(raw) == row["source_body_sha256"]
          and len(raw) == len(native) == row["end"]-va, "source or FDE")
    print(row["name"], hex(va), len(raw), "object", raw.hex())
    calls = cfg(native, va)
    fields = set()
    for off, kind, addend, sym in relocations(obj, sec):
        check((kind, addend) == (4, -4) and calls.pop(off) == bindings[sym], "call")
        fields.update(range(off, off+4))
        print(hex(va+off), "R_X86_64_PLT32", addend, sym, hex(bindings[sym]))
        if "w_u64_vec" in sym:
            scalar = off
    delta = {i for i, (a, b) in enumerate(zip(raw, native)) if a != b}
    check(not calls and fields == delta, "difference set")

    def compare(candidate):
        check(cfg(candidate, va) == cfg(linked, va), "wrong destination")
        check(candidate == linked, "unmasked mismatch")

    compare(native)
    print("linked", linked.hex())
    print("equal", len(raw)-len(delta), "->", len(raw), "sha256", sha(linked))
    # Corrupt a comparison input only. The call remains valid and in the same FDE.
    bad = bytearray(native)
    bad[scalar] ^= 1
    try:
        compare(bad)
    except ValueError as exc:
        check(str(exc) == "wrong destination", "unexpected rejection")
    else:
        raise ValueError("accepted corrupt call")
    check(all(bad[i] == raw[i] for i in range(len(raw)) if i not in fields), "control")
    print("control", hex(va+scalar), "masked pass, wrong scalar destination rejected")


with tempfile.TemporaryDirectory(dir="work") as directory:
    run(Path(directory))
