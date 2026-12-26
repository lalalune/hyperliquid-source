"""RE-001 #3925. Offline only. Run at the repository root."""

EXPECTED_OFFLINE_EXACT = ['node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 capstone 5.0.7 elftools 0.32', 'caller 28b9990 @ 28b9ba8 -> 2940610 (415)', 'caller 44a6a20 @ 44a6c40 -> 44fad20 (415)', 'caller 4d7e5d0 @ 4d7e7f0 -> 4e0c820 (415)', 'caller 2216070 @ 221657b -> 28b9990 (1169)', 'caller 2927020 @ 292728f -> 293cfd0 (313)', 'caller 449a870 @ 449ab06 -> 44fa020 (274)', 'caller 4499aa0 @ 4499e1b -> 44fa140 (167)', 'caller 449add0 @ 449afc8 -> 44fa1f0 (462)', '293d950 key lockup_duration marker cb', '293cfd0 named key evm_contract', '44fa1f0 named key R', '44fa140 immediate c tail 449a870', '44fa020 immediate b tail 36ae930', 'rustc 1.95.0 (59807616e 2026-04-14)', '28b9990 FDE=d673b0 bytes=1169 reachable=280 raw_equal_bytes=1065 rel32=28 unmasked_equal=1057 object_body_sha256=7a95b713077212bfd1a5e100b4cd66f080f60bafc374c26fea2651d92f92960c', '+9a=string@25e8bf0 +105=string@25e8bf0 +16e=Time@459f78 +17e=time@226cf70 +196=vault_user@5fe7a3 +1a3=string@25e8bf0 +1bf=address@24a5850 +1d7=leader@5fe7ad +1e4=string@25e8bf0 +200=address@24a5850 +219=states@2940610 +234=commission@293e6c0 +24c=is_closed@5fe7cf +25c=flag@29410e0 +275=duration@293d950 +28e=allow_deposits@5fe7e7 +29e=flag@29410e0 +2b2=relation@293c870 +2c7=always_close_on_withdraw@5fe801 +2d7=flag@29410e0 +2f0=side@2940df0 +373=reserve@231e050 +397=reserve@231e050 +3c1=reserve@231e050 +3f2=reserve@231e050 +425=reserve@231e050 +453=reserve@231e050 +47d=reserve@231e050', '2940610 FDE=d70814 bytes=415 reachable=112 raw_equal_bytes=403 rel32=3 unmasked_equal=403 object_body_sha256=5f9fef02ebd8106f5a22db346daf171440d9abc253c5a01fd5c7e45ead1f249c', '+11e=collect@220e980 +14c=reserve@231e050 +185=reserve@231e050', '44fad20 FDE=ec6dec bytes=415 reachable=112 raw_equal_bytes=403 rel32=3 unmasked_equal=403 object_body_sha256=5f9fef02ebd8106f5a22db346daf171440d9abc253c5a01fd5c7e45ead1f249c', '+11e=collect@4168af0 +14c=reserve@43bd910 +185=reserve@43bd910', '4e0c820 FDE=f2687c bytes=415 reachable=112 raw_equal_bytes=406 rel32=3 unmasked_equal=403 object_body_sha256=5f9fef02ebd8106f5a22db346daf171440d9abc253c5a01fd5c7e45ead1f249c', '+11e=collect@52a3070 +14c=reserve@5963a10 +185=reserve@5963a10', 'PASS double build, 4 FDEs, 9 rejected target mutations', 'snapshot mapped 238 vault windows 225 intersection 202 other 1 missing 35 vault outside 23', '28b9990 mapped=False overlaps= []', '2940610 mapped=False overlaps= []', '44fad20 mapped=False overlaps= []', '4e0c820 mapped=False overlaps= []', '220e980 foundation node115-w20-rmp-serde-a-220e980', '226cf70 dex-registry node115-i3920-hip3-serde5-226cf70', '231e050 foundation node115-coll-w12-231e050', '24a5850 foundation node115-conc-w17-24a5850', '25e8bf0 foundation node115-w20-rmp-serde-a-25e8bf0', '293c870 vaults node115-i3925-vaults-vault-field-relationship-vec-293c870', '293d950 vaults node115-i3925-vaults-vault-field-f64-vec-immediate-key-293d950', '293e6c0 vaults node115-i3925-vaults-vault-field-leader_commission-vec-293e6c0', '2940df0 vaults node115-i3925-vaults-vault-field-s-vec-immediate-key-2940df0', '29410e0 foundation node115-ser-w14-29410e0', '4168af0 foundation node115-w20-rmp-serde-b-4168af0', '43bd910 foundation node115-coll-w12-43bd910', '44a6a20 vaults node115-i3925-vaults-vault-rmp-serialize-44a6a20', '4d7e5d0 vaults node115-i3925-vaults-vault-rmp-serialize-4d7e5d0', '52a3070 foundation node115-w20-rmp-serde-a-52a3070', '5963a10 foundation node115-coll-w12-5963a10']

def offline_exact_mismatch(value):
    return None if list(value) == EXPECTED_OFFLINE_EXACT else 'offline.log'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if offline_exact_mismatch((_packet / 'offline.log').read_text().splitlines()):
        raise SystemExit('offline.log exact mismatch')

_exact_packet_check()
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PARENT = 0x28b9990
# child -> (caller, instruction, collect_seq, reserve)
FIELDS = {
    0x2940610: (PARENT, 0x28b9ba8, 0x220e980, 0x231e050),
    0x44fad20: (0x44a6a20, 0x44a6c40, 0x4168af0, 0x43bd910),
    0x4e0c820: (0x4d7e5d0, 0x4d7e7f0, 0x52a3070, 0x5963a10),
}
CALLS = dict(string=0x25e8bf0, time=0x226cf70, address=0x24a5850,
             states=0x2940610, commission=0x293e6c0, flag=0x29410e0,
             duration=0x293d950, relation=0x293c870, side=0x2940df0,
             reserve=0x231e050)
DATA = {b"Time": 0x459f78, b"vault_user": 0x5fe7a3, b"leader": 0x5fe7ad,
        b"is_closed": 0x5fe7cf, b"allow_deposits": 0x5fe7e7,
        b"always_close_on_withdraw": 0x5fe801}
XREF = {a: (p, site) for a, (p, site, _, _) in FIELDS.items()}
XREF.update({PARENT: (0x2216070, 0x221657b),
             0x293cfd0: (0x2927020, 0x292728f),
             0x44fa020: (0x449a870, 0x449ab06),
             0x44fa140: (0x4499aa0, 0x4499e1b),
             0x44fa1f0: (0x449add0, 0x449afc8)})


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


image = TARGET.read_bytes()
check(sha(image) == DIGEST, "digest")
print("node115", DIGEST, "capstone", cs.__version__, "elftools", elftools.__version__)
with TARGET.open("rb") as stream:
    elf = ELFFile(stream)
    text, ro, eh = [elf.get_section_by_name(k).header for k in
                    (".text", ".rodata", ".eh_frame")]


def read(section, a, n):
    offset = a - section.sh_addr
    check(0 <= offset <= section.sh_size - n, "section bounds")
    start = section.sh_offset + offset
    return image[start:start+n]


with open("work/index/node-115-fde.tsv") as file:
    index = {int(r["start_va"], 16): (int(r["end_va"], 16), int(r["fde_va"], 16))
             for r in csv.DictReader(file, delimiter="\t")}


def body(a):
    end, f = index[a]
    size, back, pc, n = struct.unpack("<IIiI", read(eh, f, 16))
    cie = f + 4 - back
    # Two pinned augmentation layouts, R = DW_EH_PE_pcrel | sdata4.
    prefix = {0xca6ed8: "017a5200017810011b",
              0x103d604: "017a504c5200017810079b11244b051b1b"}[cie]
    check(read(eh, cie+8, len(prefix)//2).hex() == prefix, "CIE")
    check(size >= 12 and f+8+pc == a and a+n == end, "FDE")
    return read(text, a, n)


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def cfg(a):
    raw = body(a)
    code = {i.address: i for i in md.disasm(raw, a)}
    seen, queue = {}, [a]
    while queue:
        pc = queue.pop()
        if pc in seen:
            continue
        i = seen[pc] = code[pc]
        if i.mnemonic in ("ret", "ud2", "int3"):
            continue
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if a <= dest < a+len(raw):
                    queue.append(dest)
                else:
                    check(dest in index, "tail")
            if i.mnemonic == "jmp":
                continue
        if pc+i.size < a+len(raw):
            queue.append(pc+i.size)
    return seen


def rel(raw, k):
    return struct.unpack_from("<i", raw, k)[0]


def xrefs():
    raw = read(text, text.sh_addr, text.sh_size)
    hits = {a: [] for a in XREF}
    for m in re.finditer(b"[\xe8\xe9]", raw[:-4]):
        k = m.start()
        dest = text.sh_addr+k+5+rel(raw, k+1)
        if dest in hits:
            hits[dest].append(text.sh_addr+k)
    for dest, (p, site) in XREF.items():
        i = cfg(p)[site]
        check(hits[dest] == [site] and i.mnemonic == "call" and
              i.operands[0].imm == dest, "direct xref")
        print(f"caller {p:x} @ {site:x} -> {dest:x} ({len(body(dest))})")


def compile_bodies(tmp):
    out = Path(tmp)/"vault.o"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib",
                    "-C", "opt-level=3", "-C", "overflow-checks=true",
                    "--emit=obj", "-o", out, HERE/"vault.rs"], check=True)
    result = {}
    with out.open("rb") as f:
        obj = ELFFile(f)
        for section in obj.iter_sections():
            if not section.name.startswith(".rela.text._ZN5vault"):
                continue
            match = re.search(r"(serialize_vault|states)17h", section.name)
            if not match:
                continue
            code = obj.get_section(section["sh_info"]).data()
            slots = {}
            for r in section.iter_relocations():
                k = r["r_offset"]
                sym = obj.get_section(section["sh_link"]).get_symbol(r["r_info_sym"])
                src = obj.get_section(sym["st_shndx"])
                check(r["r_addend"] == -4 and k not in slots, "relocation")
                if r["r_info_type"] == 4:
                    name = src.name
                    if "do_reserve_and_handle" in name:
                        slots[k] = "reserve"
                    else:
                        slots[k] = re.search(r"5vault\d+([a-z]+)17h", name)[1]
                else:
                    check(r["r_info_type"] == 2 and src.name.startswith(".rodata")
                          and sym["st_value"] == 0, "data symbol")
                    slots[k] = src.data()[:sym["st_size"] or None]
            result[match[1]] = (code, slots)
    return result


def compare(a, raw, code, slots, targets):
    check(len(raw) == len(code), "extent")
    ins = cfg(a)
    check(sum(i.size for i in ins.values()) == len(raw), "CFG coverage")
    operands = {}
    for pc, i in ins.items():
        if i.mnemonic == "call":
            check(i.bytes[0] == 0xe8, "indirect")
            operands[pc-a+1] = str
        if any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP
               for o in i.operands):
            check(i.mnemonic == "lea" and i.disp_size == 4, "RIP")
            operands[pc-a+i.disp_offset] = bytes
    check(operands == {k: type(v) for k, v in slots.items()}, "operand map")
    masked = set()
    for k, name in slots.items():
        dest = a+k+4+rel(raw, k)
        if isinstance(name, bytes):
            check(dest == DATA[name] and read(ro, dest, len(name)) == name, "literal")
        else:
            check(dest == targets[name], "callee")
        masked.update(range(k, k+4))
    check(len(masked) == len(slots)*4, "mask overlap")
    check(all(i in masked or x == y for i, (x, y) in enumerate(zip(raw, code))), "body")
    return len(ins), sum(x == y for x, y in zip(raw, code)), len(raw)-len(masked)


def reconcile():
    # Report the moving snapshot separately from the invariant binary proof.
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    by_range = {(w["start"], w["end"]): w for w in windows}
    with (HERE.parent/"RE-001-node115-vaults-mapped-inventory/inventory.tsv").open() as f:
        mapped = {(int(r["start_va"], 16), int(r["end_va"], 16))
                  for r in csv.DictReader(f, delimiter="\t")}
    vault = {k for k, w in by_range.items() if w["component"] == "vaults"}
    print("snapshot mapped", len(mapped), "vault windows", len(vault),
          "intersection", len(mapped & vault), "other", len((mapped & by_range.keys()) - vault),
          "missing", len(mapped - by_range.keys()), "vault outside", len(vault-mapped))
    for a in [PARENT, *FIELDS]:
        end = index[a][0]
        print(f"{a:x} mapped={(a,end) in mapped} overlaps=",
              [w["id"] for w in windows if w["start"] < end and a < w["end"]])
    external = set(CALLS.values()) - set(FIELDS)
    for _, _, collect, reserve in FIELDS.values():
        external.update((collect, reserve))
    for a in sorted(external | {0x44a6a20, 0x4d7e5d0}):
        raw = body(a)
        w = by_range[a, a+len(raw)]
        check(w["target_body_sha256"] == sha(raw) and w["relocation_qualified"],
              "catalogue target")
        print(f"{a:x} {w['component']} {w['id']}")


def keys():
    # Two overlapping 8-byte stores in the named arm of the duration helper.
    code = cfg(CALLS["duration"])
    key = bytearray(15)
    for pc, pos in [(0x293d987, 7), (0x293d996, 0)]:
        load = code[pc]
        store = code[pc+load.size]
        check(load.mnemonic == "movabs" and store.mnemonic == "mov"
              and store.op_str == "qword ptr [rcx + rax" + (" + 7]" if pos else "]") + ", r8"
              and load.reg_name(load.operands[0].reg) == "r8", "key stores")
        key[pos:pos+8] = load.operands[1].imm.to_bytes(8, "little")
    check(key == b"lockup_duration" and code[0x293d9be].operands[1].imm == 0xcb,
          "duration encoding")
    check(cfg(PARENT)[0x28b9bfa].op_str == "rdx, qword ptr [r15 + 0x78]", "load")
    print("293d950 key", key.decode(), "marker cb")
    for a, pc, literal in [(0x293cfd0, 0x293cfea, b"evm_contract"),
                           (0x44fa1f0, 0x44fa217, b"R")]:
        nodes = cfg(a)
        i = nodes[pc]
        n = nodes[pc+i.size].operands[1].imm
        check(read(ro, pc+i.size+i.disp, n) == literal, "neighbor literal")
        print(f"{a:x} named key {literal.decode()}")
    for a, pc, marker, dest in [(0x44fa140, 0x44fa16e, 99, 0x449a870),
                                (0x44fa020, 0x44fa052, 98, 0x36ae930)]:
        nodes = cfg(a)
        check(nodes[pc].operands[1].imm == marker and any(
            i.mnemonic == "jmp" and i.operands[0].imm == dest for i in nodes.values()),
            "neighbor tail")
        print(f"{a:x} immediate {chr(marker)} tail {dest:x}")


def verify():
    xrefs()
    keys()
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        builds = compile_bodies(tmp)
        check(builds == compile_bodies(tmp), "rebuild")
    for a in [PARENT, *FIELDS]:
        raw = body(a)
        if a == PARENT:
            code, slots = builds["serialize_vault"]
            targets = CALLS
            check(set(slots.values()) == set(DATA) | set(CALLS), "parent edges")
        else:
            code, slots = builds["states"]
            targets = dict(collect=FIELDS[a][2], reserve=FIELDS[a][3])
            check(list(slots.values()) == ["collect", "reserve", "reserve"], "field edges")
        count, equal, unmasked = compare(a, raw, code, slots, targets)
        print(f"{a:x} FDE={index[a][1]:x} bytes={len(raw)} reachable={count} "
              f"raw_equal_bytes={equal} rel32={len(slots)} unmasked_equal={unmasked} "
              f"object_body_sha256={sha(code)}")
        print(" ".join(f"+{k:x}={v.decode() if isinstance(v, bytes) else v}"
                       f"@{a+k+4+rel(raw,k):x}" for k, v in slots.items()))
        for k, reason in [(0, "body"), (next(iter(slots)), "callee")] + (
                [(next(k for k,v in slots.items() if v == b"Time"), "literal")]
                if a == PARENT else []):
            damaged = bytearray(raw)
            damaged[k] ^= 1
            try:
                compare(a, damaged, code, slots, targets)
            except ValueError as err:
                check(str(err) == reason, "wrong rejection")
            else:
                raise ValueError("accepted corruption")
    print("PASS double build, 4 FDEs, 9 rejected target mutations")


if __name__ == "__main__":
    verify()
    reconcile()
