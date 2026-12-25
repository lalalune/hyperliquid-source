"""Offline replay from the repository root. Only fresh Rust tests execute."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
here = Path(__file__).parent
work = Path("work/part-bridge-02")
work.mkdir(parents=True, exist_ok=True)
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
node = Path("artifacts/node/115/hl-node")
assert sha(node.read_bytes()) == digest
print("node", digest)
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"


def section(name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s.data()


text, code = section(".text")
ro, constants = section(".rodata")
relro, records = section(".data.rel.ro")
got, slots = section(".got")
relative = {a: v for a, k, v in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if k == 8}
hdr, index = section(".eh_frame_hdr")
eh, frames = section(".eh_frame")
assert index[:4] == bytes.fromhex("011b033b")
fdes = {hdr+a: hdr+f for a, f in struct.iter_unpack("<ii", index[12:])}
cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def decode(start):
    # Verify the indexed FDE itself, including its CIE and pcrel sdata4 start.
    pos = fdes[start] - eh
    size, back, delta, length = struct.unpack_from("<IIiI", frames, pos)
    cie = pos + 4 - back
    assert frames[cie+4:cie+8] == bytes(4) and size >= 12
    assert eh + pos + 8 + delta == start
    body = code[start-text:start-text+length]
    ins = {i.address: i for i in cs.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == length
    print(f"FDE {fdes[start]:#x} {start:#x}+{length} {sha(body)}")
    return body, ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def rip(i):
    return i.address + i.size + i.disp


bridge = decode(0x4302cd0)[1][0x4302d85]
show(bridge)
print("bridge slot", hex(rip(bridge)), "->", hex(relative[rip(bridge)]))
assert bridge.bytes[:2] == b"\xff\x15" and relative[rip(bridge)] == 0x169e350
bindings = {}
for caller, sites in [(0x169e350, (0x169e3b3, 0x169e3c4)),
                      (0x169e1d0, (0x169e205, 0x169e232))]:
    instructions = decode(caller)[1]
    for kind, site in zip(("head_len", "tail_len"), sites):
        i = instructions[site]
        show(i)
        assert i.bytes[0] == 0xe8
        addr = i.operands[0].imm
        assert bindings.setdefault(kind, addr) == addr

rust = ["rustc", "+1.95.0"]
version = sp.check_output(rust + ["-vV"], text=True)
commit = version.split("commit-hash: ")[1].splitlines()[0]
assert "host: x86_64-unknown-linux-gnu" in version
print(version.splitlines()[0])
root = sp.check_output(rust + ["--print", "sysroot"], text=True).strip()
# Vendor directory is a build-path hypothesis. No line or column substitution.
flags = rust + ["-O", "-C", "overflow-checks=yes", "-Adead_code", "--edition=2021",
                "--target=x86_64-unknown-linux-gnu",
                f"--remap-path-prefix={root}/lib/rustlib/src/rust=/rustc/{commit}",
                f"--remap-path-prefix={here}=/home/ubuntu/hl/code_Mainnet/z_vendor/ethabi/src",
                str(here / "encoder.rs")]
sp.run(flags + ["--test", "-o", work/"tests"], check=True)
sp.run([work/"tests", "--quiet"], check=True, stdout=sp.PIPE)
print("bridge_and_limits ok, five overflow cases")
obj = work/"sizes.o"
sp.run(flags + ["--crate-type=lib", "--emit=obj", "-o", obj], check=True)
o = ELFFile(obj.open("rb"))
sections = {s.name: s for s in o.iter_sections()}
symtab = sections[".symtab"]


def relas(name):
    for r in sections[".rela"+name].iter_relocations():
        s = symtab.get_symbol(r["r_info_sym"])
        key = s.name or o.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], key, r["r_addend"] + s["st_value"]


def one(seq):
    item, = seq
    return item


bases = {}
for kind, addr in bindings.items():
    name = one(n for n in sections if n.startswith(".text.") and kind in n)
    bases[name] = addr
table = one(n for n in sections if n.startswith(".rodata.") and "tail_len" in n)
# Infer the switch base from its complete five compiler-generated offsets.
elements = list(relas(table))
assert len(elements) == 5 and sections[table].data() == bytes(20)
wanted = []
for p, k, key, add in elements:
    assert p == len(wanted)*4 and k == 2 and bases[key] == bindings["tail_len"]
    wanted.append(bases[key]+add-p)
    print("table RELA", p, k, key, add)
bases[table] = one(ro+p for p in range(0, len(constants)-19, 4)
                   if struct.unpack_from("<i", constants, p)[0]+ro+p == wanted[0]
                   and all(ro+p+d == a for d, a in zip(struct.unpack_from("<5i", constants, p), wanted)))
switch = struct.pack("<5i", *(a-bases[table] for a in wanted))


def valid_switch(blob):
    return [bases[table]+d for d in struct.unpack("<5i", blob)] == wanted


offset = bases[table]-ro
actual = constants[offset:offset+20]
assert actual == switch and valid_switch(actual)
corrupt = bytearray(actual)
corrupt[8] ^= 1
assert not valid_switch(corrupt)
print("table", hex(bases[table]), sections[table].data().hex(), switch.hex(),
      "corrupt third entry rejected")


def identify(raw, path):
    return [a for a, ptr in relative.items() if relro <= a <= relro+len(records)-24
            and records[a-relro:a-relro+24] == raw and constants[ptr-ro:ptr-ro+len(path)] == path
            and ro <= ptr < ro+len(constants)]


locations = []
for name, sec in sections.items():
    if not name.startswith(".data.rel.ro."):
        continue
    p, k, key, add = one(relas(name))
    raw = sec.data()
    zero, length, line, col = struct.unpack("<QQII", raw)
    assert (p, k, zero) == (0, 1, 0)
    path = sections[key].data()[add:add+length]
    assert len(path) == length
    locations.append((name, raw, path, line, col, p, k, key, add))

# Resolve all unique encoder records before selecting a core Location.
anchors = [one(identify(raw, path)) for _, raw, path, *_ in locations
           if path.endswith(b"/encoder.rs")]
assert len(anchors) == 4
for name, raw, path, line, col, p, k, key, add in locations:
    candidates = identify(raw, path)
    if path.endswith(b"/accum.rs"):
        def distance(a):
            return min(abs(a-b) for b in anchors)
        nearest, runner, *_ = sorted(candidates, key=distance)
        assert distance(nearest) < distance(runner)
        print("accum candidates", len(candidates), "nearest distances",
              distance(nearest), distance(runner))
        bases[name] = nearest
        duplicate = (name, runner)
    else:
        bases[name] = one(candidates)
    corrupt = bytearray(raw)
    corrupt[20] ^= 1
    assert not identify(corrupt, path)
    print(name, hex(bases[name]), raw.hex(), "RELA", p, k, key, add,
          hex(relative[bases[name]]), path.decode(), line, col, "bad-column rejected")

panic = {}
for op, packet in [("add", "p256-keccak-sha2-link"), ("mul", "std-float-link")]:
    data = json.loads((here.parent/f"RE-002-node115-{packet}/linked-comparison.json").read_text())
    assert data["target_sha256"] == digest
    symbol = one(s.name for s in symtab.iter_symbols() if s.name.endswith(f"panic_const_{op}_overflow"))
    row = one(r for r in data["records"] if r.get("symbol") == symbol or
              any(b["symbol"] == symbol for b in r.get("builds", [])))
    panic[op] = symbol
    helper = row["start"]
    assert sha(decode(helper)[0]) == row["sha256"]
    bases[symbol] = one(a for a, v in relative.items() if got <= a < got+len(slots) and v == helper)
    print(symbol, hex(bases[symbol]), "->", hex(helper))


def link(name, mapping):
    result = bytearray(sections[name].data())
    for p, k, key, add in relas(name):
        assert k in (2, 4, 9) and result[p:p+4] == bytes(4)
        struct.pack_into("<i", result, p, mapping[key]+add-(mapping[name]+p))
    return result


for name in (n for n in bases if n.startswith(".text.")):
    start = bases[name]
    target, ins = decode(start)
    raw = sections[name].data()
    print(name, "object", raw.hex())
    assert len(target) == len(raw)
    placed = link(name, bases)
    print("placed", placed.hex())
    assert placed == target
    assert sum(x != y for x, y in zip(raw, target)) == 4 * len(list(relas(name)))
    for p, k, key, add in relas(name):
        print("RELA", p, k, key, add, hex(bases[key]))
        site = one(i for a, i in ins.items() if a <= start+p < a+i.size)
        offset = site.imm_offset if k == 4 else site.disp_offset
        assert site.address + offset == start+p and add == -4
        show(site)
    for i in ins.values():
        if i.mnemonic.startswith("j") and i.op_str != "rax":
            assert i.operands[0].imm in ins
    if "tail_len" in name:
        assert all(a in ins for a in wanted)
        show(one(i for i in ins.values() if i.mnemonic == "jmp" and i.op_str == "rax"))
    wrong = dict(bases)
    wrong[panic["mul"]] = bases[panic["add"]]
    if "head_len" in name:
        key, alternative = duplicate
        assert link(name, {**bases, key: alternative}) != target
        print("duplicate accum rejected", hex(alternative))
    assert link(name, wrong) != target
    print("raw differences", sum(a != b for a,b in zip(raw,target)),
          "placed equal", len(target), "wrong multiply GOT rejected")

for suffix in ("", "/permutation-adapter"):
    manifest = "src/node115-bridge-preimage" + suffix + "/Cargo.toml"
    result = sp.check_output(["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked",
                              "--target-dir", work/"cargo", "--manifest-path", manifest,
                              "--quiet"], text=True)
    print(manifest)
    for line in result.splitlines():
        if line.startswith("test result:"):
            print(line.split("; finished")[0])
