"""Static #115 optional tif field comparison. Run from the checkout root."""
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
CODEC = Path("src/node115-tif-name-codec")
START = 0x260eef0
PARENT = 0x25ddf30
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Names and addresses come from registered peers and the Tif serializer packet.
PEERS = {
    "9write_str17": (0x25e8bf0, "node115-w20-rmp-serde-a-25e8bf0"),
    "types..Tif$GT$9serialize": (0x25da5c0, "node115-fp-ser-orderbook-25da5c0"),
    "21do_reserve_and_handle": (0x231e050, "node115-coll-w12-231e050"),
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, cwd):
    result = subprocess.run(args, cwd=cwd, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    check(result.returncode == 0, result.stdout[-2000:])
    return result.stdout.splitlines()


def build(out):
    base = HERE.parent / "RE-007-i3920-tracker-bool-field"
    (out / "src").mkdir()
    shutil.copy(HERE / "probe.rs", out / "src/lib.rs")
    shutil.copy(CODEC / "src/lib.rs", out / "src/codec.rs")
    shutil.copy(base / "Cargo.lock", out)
    manifest = (base / "Cargo.toml.in").read_text().replace("@ROOT@", str(Path.cwd()))
    (out / "Cargo.toml").write_text(manifest)
    shutil.copytree("src/node115-db/vendor/rmp-0.8.14", out / "rmp-0.8.14")
    triple = "x86_64-unknown-linux-gnu"
    opts = ["-j2", "--locked", "--offline", "--lib", "--target-dir", str(out / "target")]
    run(["cargo", "+1.95.0", "rustc", *opts, "--release", "--target", triple,
         "--", "--emit=obj", "-Csave-temps", "-Copt-level=2",
         "-Cllvm-args=-inline-threshold=80", "-Cpasses=argpromotion",
         "-Ccodegen-units=1"], out)
    obj, = (out / "target" / triple / "release/deps").glob(
        "alt_action_harness-*.alt_action_harness.*-cgu.*.rcgu.o")
    log = run(["cargo", "+1.95.0", "test", *opts, "--", "--nocapture"], out)
    rows = [line for line in log if line.startswith("wire ")]
    check(len(rows) == 12, "wire test missing")
    print(*rows, sep="\n")
    return ELFFile(io.BytesIO(obj.read_bytes()))


def extract(obj):
    symbols = obj.get_section_by_name(".symtab")
    sym, = [s for s in symbols.iter_symbols() if "10time_field17" in s.name
            and s["st_info"]["type"] == "STT_FUNC"]
    sec = obj.get_section(sym["st_shndx"])
    body = sec.data()
    check(sym["st_size"] == len(body) == 138 and sym["st_value"] == 0, "extent")
    rels = obj.get_section_by_name(".rela" + sec.name)
    check(rels["sh_info"] == sym["st_shndx"], "relocation section")
    edges = {}
    for rel in rels.iter_relocations():
        ref = symbols.get_symbol(rel["r_info_sym"])
        dest = obj.get_section(ref["st_shndx"])
        name = ref.name or dest.name
        key, = [key for key in PEERS if key in name]
        offset = rel["r_offset"]
        check(rel["r_info_type"] == 4 and rel["r_addend"] == -4
              and ref["st_value"] == 0 and body[offset:offset+4] == bytes(4), "PLT32")
        edges[offset] = PEERS[key][0]
        print(f"+{offset:#x} R_X86_64_PLT32 {name.split('17h')[0]} -4",
              "local section bytes", dest.data_size)
    check(len(edges) == 3 and set(edges.values()) == {a for a, _ in PEERS.values()},
          "peer set")
    return body, edges


def compare(raw, body, edges):
    fields = set()
    for offset, peer in edges.items():
        delta = int.from_bytes(raw[offset:offset+4], "little", signed=True)
        check(START + offset + 4 + delta == peer, "wrong peer")
        fields.update(range(offset, offset+4))
    diff = [i for i, (a, b) in enumerate(zip(raw, body, strict=True)) if a != b]
    check(set(diff) <= fields, "non-relocation mismatch")
    return diff


def main():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    check(sha(image) == SHA, "digest")
    print("RE-006 #115", SHA, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(run(["rustc", "+1.95.0", "-V"], ".")[0])
    elf = ELFFile(io.BytesIO(image))
    fdes = {r["start"]: r for r in eh_frame_records(image)[1]}
    rows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]

    def read(addr, size, section=".text"):
        sec = elf.get_section_by_name(section)
        pos = addr - sec["sh_addr"]
        check(0 <= pos <= sec.data_size - size, "section")
        off = sec["sh_offset"] + pos
        return image[off:off+size]

    def extent(addr):
        r = fdes[addr]
        data = read(addr, r["end"] - addr)
        print(f"FDE {r['fde']:#x} {addr:#x}..{r['end']:#x}", sha(data))
        return data

    for peer, label in PEERS.values():
        row, = [r for r in rows if r["id"] == label]
        check(row["start"] == peer and row["end"] == fdes[peer]["end"]
              and row["raw_equal"] and row["target_body_sha256"] == sha(extent(peer)), label)
    raw = extent(START)
    check(len(raw) == 138, "target extent")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    parent = {i.address: i for i in md.disasm(extent(PARENT), PARENT)}
    key = parent[0x25de2ed]
    check(key.reg_name(key.operands[1].mem.base) == "rip", "key base")
    addr = key.address + key.size + key.disp
    size = parent[0x25de2f7].operands[1].imm
    check(read(addr, size, ".rodata") == b"tif" and parent[0x25de2e6].disp == 0xa5
          and parent[0x25de2ff].operands[0].imm == START, "caller")
    print(f"key {addr:#x} tif")
    code = {i.address: i for i in md.disasm(raw, START)}
    check(sum(i.size for i in code.values()) == len(raw), "decode")
    for i in [*parent.values(), *code.values()]:
        if 0x25ddf3e <= i.address <= 0x25ddf47 or 0x25de2e6 <= i.address <= 0x25de308 or i.address in code:
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        body, edges = extract(build(Path(tmp).resolve()))
    print("object", body.hex())
    print("target", raw.hex())
    pending, seen = [START], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        ins = code[pc]
        if ins.mnemonic.startswith("j") or ins.mnemonic == "call":
            target = ins.operands[0].imm
            if target in code:
                pending.append(target)
            else:
                check(edges.get(pc + ins.imm_offset - START) == target, "external edge")
        if ins.mnemonic not in ("jmp", "ret"):
            pending.append(pc + ins.size)
    check(seen == set(code), "unreachable instruction")
    diff = compare(raw, body, edges)
    print("reachable", len(seen), "raw equal", len(raw)-len(diff), "diff offsets", diff)
    for offset, reason in [(0x28, "non-relocation mismatch"), (0x62, "wrong peer")]:
        damaged = bytearray(raw)
        damaged[offset] ^= 1
        try:
            compare(damaged, body, edges)
        except ValueError as exc:
            check(str(exc) == reason, "unexpected failure")
            print(f"rejected +{offset:#x}", reason)
        else:
            raise ValueError("corruption accepted")


if __name__ == "__main__":
    main()
