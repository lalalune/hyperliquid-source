"""RE-002 #3929, tracing metadata, GOT and registration paths for #115."""
from collections import Counter, defaultdict
from contextlib import redirect_stdout
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from runpy import run_path
import subprocess
import sys

from elftools.elf.elffile import ELFFile

from paths import calls
from refs import references


if not __debug__:
    raise RuntimeError("requires assertions")

baseline = Path("research/work-items/RE-002-i3929-elf-tracing-metadata")
with redirect_stdout(StringIO()) as log:
    old = run_path(str(baseline / "check.py"))
assert log.getvalue() == (baseline / "offline.log").read_text(encoding="utf-8")
print("node #115", old["SHA"])
read, inside, ends = old["read"], old["inside"], old["ends"]
results, ptr, matched = old["results"], old["ptr"], old["matched"]
obj = Path(sys.argv[2]) / "target/release/deps/hyper.o"
keys, methods = old["source"](obj)
print("patched hyper", sha256(obj.read_bytes()).hexdigest(), len(keys))
archive, = obj.parent.glob("libtracing_core-*.rlib")
setters = []
for member in subprocess.check_output(["ar", "t", archive], text=True).splitlines():
    if member.endswith(".o"):
        unit = ELFFile(BytesIO(subprocess.check_output(["ar", "p", archive, member])))
        section = unit.get_section_by_name(".text."+methods[0])
        if section:
            assert not unit.get_section_by_name(".rela"+section.name)
            setters.append(section.data())
assert setters == [old["setter"]]
print(methods[0], setters[0].hex(), methods[1].hex(), methods[2].hex())
assert methods[1:3] == (old["getter"], old["private"])
print("patched TypeId", methods[-1].hex(), "node", old["observed"].hex())
assert methods[-1] != old["observed"]
fork = {m for m, (key, _, _) in results.items() if key[4][3].startswith("z_forks/hyper-fork/")}
now = {m for m in fork if results[m][0] in keys}
assert len(fork) == 160 and len(now) == 158 and matched & fork <= now
assert all(len(keys[results[m][0]]) == 1 for m in now)
assert len({results[m][0] for m in now}) == len(now)
print("fork additions: M C vtable fields name file line compiler_META")
for m in sorted(now-matched):
    key, r, _ = results[m]
    print(*(hex(x) for x in (m, r[64], r[72], r[48], r[16], r[96])),
          old["word"](key[0], 8) >> 32, *keys[key])
    for i in (0, 12, 56, 112):
        bad = bytearray(key[0])
        bad[i] ^= 1
        assert (bytes(bad), *key[1:]) not in keys
    assert (*key[:-1], ("messages",)) not in keys


def storage(scope):
    spans, slots, strings = set(), set(), set()
    for m in scope:
        key, r, _ = results[m]
        for sec, a, n in [(old["DR"], m, 120), (".data", r[64], 24),
                          (old["DR"], r[72], 48), (old["DR"], r.get(48), len(key[3]))]:
            if not n:
                continue
            spans.update(range(a, a+n))
            raw, edges = old["target_record"](sec, a, n)
            for i, dest in edges.items():
                slots.add(a+i)
                if inside(".rodata", dest):
                    strings.update(range(dest, dest+old["word"](raw, i+8)))
    return len(spans), len(slots), len(spans)-8*len(slots), len(strings)


print("pairs bytes RELATIVE nonpointer rodata")
for scope in matched, matched | now, set(results):
    print(len(scope), *storage(scope))

# Follow PC32 to the actual message bytes and the associated __CALLSITE.
elf = ELFFile(BytesIO(obj.read_bytes()))
symbols = elf.get_section_by_name(".symtab")
text = old["secs"][".text"]
base = text["address"]
data = read(".text", base, text["size"])
messages = {0x2e7d610: (0x645a180, "13get_host_port", 280, b"Http::connect;", 0x438ef0),
            0x2e8c660: (0x645ccc0, "7fulfill", 236, b"pending upgrade fulfill", 0x62269c)}
for a, (m, fragment, line, prefix, target) in messages.items():
    key, r, _ = results[m]
    assert m not in now
    source_key, = [k for k in keys if k[4][3] == key[4][3] and old["word"](k[0], 8) >> 32 == line]
    diff = [i for i, (x,y) in enumerate(zip(source_key[0], key[0])) if x != y]
    assert diff == [12] and source_key[1:4] == key[1:4]
    assert source_key[4][1:] == key[4][1:] and source_key[5] == key[5]
    print("different", hex(m), source_key[4][0], key[4][0], "offsets", diff)
    func, = [s for s in symbols.iter_symbols() if fragment+"17h" in s.name and s["st_size"]
             and s["st_info"]["type"] == "STT_FUNC"]
    sec = elf.get_section(func["st_shndx"])
    assert func["st_value"] == 0 and func["st_size"] == sec.data_size
    assert sec.data_size != ends[a]-a
    print("extent mismatch", func.name, sec.data_size, hex(a), ends[a]-a,
          sha256(sec.data()).hexdigest(), sha256(read(".text", a, ends[a]-a)).hexdigest())
    candidates = []
    offsets = []
    site_sections = set()
    for f in elf.get_section_by_name(".rela"+sec.name).iter_relocations():
        if f["r_info_type"] != 2:
            continue
        sym = symbols.get_symbol(f["r_info_sym"])
        dst = elf.get_section(sym["st_shndx"])
        start = sym["st_value"]+f["r_addend"]+4
        if fragment+"10__CALLSITE" in dst.name:
            offsets.append(start)
            site_sections.add(sym["st_shndx"])
        if dst.name.startswith(".rodata"):
            literal = dst.data()[start:].split(b"\0", 1)[0]
            if prefix in literal:
                candidates.append((f["r_offset"], literal + (b"\0" if line == 280 else b"")))
    assert 16 in offsets and 0 in offsets
    site_section, = site_sections
    site = elf.get_section(site_section)
    back, = elf.get_section_by_name(".rela"+site.name).iter_relocations()
    meta = elf.get_section(symbols.get_symbol(back["r_info_sym"])["st_shndx"])
    assert back["r_info_type"] == 1 and back["r_offset"] == back["r_addend"] == 0
    assert meta.name.endswith("META17h"+keys[source_key][0])
    field, literal = candidates.pop()
    assert not candidates and read(".rodata", target, len(literal)) == literal
    assert read(".rodata", target+1, len(literal)) != literal
    refs = list(references(read(".text", a, ends[a]-a), a, {a: ends[a]}, {target}))
    (_, ip, code, mnemonic, _), = refs
    assert mnemonic == "lea"
    print("PC32", field, "callsite offsets", offsets, "node", hex(ip), code.hex(),
          hex(target), literal.hex())

# Direct C/+16 and indirect GOT(C) loads. Cover the registration slot separately.
sites = {r[64]: m for m, (_, r, _) in results.items()}
gots = {s: c for s, c in ptr.items() if c in sites and inside(".got", s, 8)}
register = 0x64df768
assert {s for s, c in ptr.items() if c == 0x5d000d0} == {register}
assert ends[0x5d000d0] == 0x5d001bc
assert len(set(gots.values())) == len(gots) == 328
assert {s for s, c in ptr.items() if c in sites} == set(gots) | {m+64 for m in results}
slots = {**gots, register: 0x5d000d0}
assert sorted((s,k,c) for s,k,c in old["entries"] if s in slots) == [
    (s,8,c) for s,c in sorted(slots.items())]
assert all(read(".got", s, 8) == bytes(8) for s in slots)
print("register", hex(register), hex(ptr[register]))
direct = set(sites) - set(gots.values())
refs = defaultdict(dict)
loads = defaultdict(list)
pairs = set()
branches = set()
kinds = Counter()
for a, ip, code, op, d in references(data, base, ends,
                                      set(slots) | set(sites) | {s+16 for s in sites}):
    if d == register:
        assert op == "call"
        branches.add((a, ip))
        continue
    if d in gots:
        c = gots[d]
        assert op == "mov"
        refs[a][ip] = c
        kind = "got"
    elif d in sites:
        assert d in direct and op in ("mov", "lea")
        c = d
        if op == "lea":
            refs[a][ip] = c
        kind = op
    else:
        c = d-16
        assert c in direct and op == "movzx"
        kind = "interest"
    assert len(code) == 7
    kinds[kind] += 1
    loads[a,c].append((ip, code))
    pairs.add((a,c))
print("refs", sorted(kinds.items()), "pairs", len(pairs), "FDEs", len(refs))
assert set(c for _,c in pairs) == set(sites)
assert len(branches) == len(pairs) == 1241 and len(refs) == 432
assert sum(kinds.values()) == 3729
print("FDE end call call_bytes M C GOT path_offsets_from_FDE xref_offsets:bytes")
reverse = {c: s for s, c in gots.items()}
resolved = set()
for a, origins in sorted(refs.items()):
    raw = read(".text", a, ends[a]-a)
    for ip, paths in calls(raw, a, origins, register):
        branches.remove((a, ip))
        (c, path), = paths.items()
        assert (a,c) in pairs and (a,c) not in resolved
        resolved.add((a,c))
        print(*(f"{x:x}" for x in (a, ends[a], ip)), raw[ip-a:ip-a+6].hex(),
              *(f"{x:x}" for x in (sites[c], c, reverse.get(c, 0))),
              ",".join(f"{i-a:x}" for i in path),
              ",".join(f"{i-a:x}:{code.hex()}" for i, code in loads[a,c]))
assert not branches and resolved == pairs
assert (0x2e7d610, 0x64f2ce0) in pairs and (0x2e8c660, 0x64f32b0) in pairs
print("registration", len(resolved), "distinct sites", len(sites), "GOT", len(gots),
      "direct", len(direct), "direct paths", sum(c in direct for a,c in resolved))

# Break the R15 -> RDI transfer, then the registration destination, on a real path.
a = 0x14f7200
call = 0x14f7ee3
original = read(".text", a, ends[a]-a)
assert original[call-a-3:call-a] == bytes.fromhex("4c89ff")
assert 0x64f34a8 in dict(calls(original, a, refs[a], register))[call]
bad = bytearray(original)
bad[call-a-1] ^= 1
assert not dict(calls(bytes(bad), a, refs[a], register))[call]
bad = bytearray(original)
bad[call-a+2] ^= 1
assert call not in dict(calls(bytes(bad), a, refs[a], register))
print("controls passed: 17 x 5 metadata/field, two shifted literals, RDI and disp32")
