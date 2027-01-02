"""Relink OpenSSL error and formatter FDEs for the Linux x86-64 #115 target."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "RE-002-node115-url-source-link/rebuild.py"
if sha256(SCRIPT.read_bytes()).hexdigest() != "3a94da4648c36d9f1947be0a6bbfb1bedb72ada2d4eda597380ae8cd451a9b3d":
    raise ValueError("changed linker")
url = SimpleNamespace(**runpy.run_path(str(SCRIPT)))
db, uw, require, digest = url.db, url.uw, url.require, url.digest
LOCK = "09b4e931f077622a249fbf49f6c8f1497cba135824c438ca7247e3cd30a52d68"
REGISTRY = "13b7597d7d4a89b876ae3b8faeeed4e74d9aaf8fbabc73a23472a22084a96446"
CENSUS = "e10d28380eb8adb98bd7f5b9acea5d0927ba357445c71b61eba431e7995c7ba4"
BODIES = "2c1b3154a658b8c0714ff25b8cdcb61c2d884e5d325396919cedf9dbd2924b16"
SV1 = "0a4a36b2a55e95214b8a5dcd9f312e76ff90a0caf1683b3c0cf0c5fce5d1f4e6"
FIRST, TAIL, END = 0x5d00a30, 0x5d01610, 0x5d01bc0


def load(target):
    db.checked(HERE / "probe/Cargo.lock", LOCK)
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    ts, rs, ds = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".data.rel.ro")]
    lo, hi = db.bounds(elf, ".got")
    relative = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    env = SimpleNamespace(text=ts.data(), base=ts["sh_addr"], ro=rs.data(), rb=rs["sh_addr"],
                          relro=ds.data(), rbase=ds["sh_addr"], relative=relative, slots=defaultdict(list),
                          frames=frames, got={}, definitions={}, report={}, names={})
    for p, t in relative.items():
        if lo <= p < hi:
            env.slots[t].append(p)
    env.scope = [v for v in frames if FIRST <= v < END]
    directory = target / "x86_64-unknown-linux-gnu/release/deps"
    for f in sorted(directory.glob("tlsprobe-*.rcgu.o")):
        crate = f.name.split(".")[1].split("-")[0]
        if crate not in ("tlsprobe", "core", "std", "openssl", "rustc_demangle"):
            continue
        o = db.Object(f.read_bytes())
        if crate in ("tlsprobe", "core", "rustc_demangle"):
            require(not hasattr(env, crate), "mixed build")
            setattr(env, crate, o)
        for sym, _, i, value in o.syms:
            if i and i < len(o.names) and sym:
                env.definitions[sym] = o, i, value
    alternate, = sorted(target.glob("tlsprobe.tlsprobe.*-cgu.0.rcgu.o"))
    env.alt = db.Object(alternate.read_bytes())
    env.std = json.loads(db.checked(HERE.parent / "RE-002-node115-std-census/census.json", uw.z.CENSUS))["records"]
    return env


def wave4(env):
    path = HERE.parent / "RE-002-node115-thinlto-wave4-census"
    fmt, table, adapter = json.loads(db.checked(HERE / "sv1.json", SV1))
    row, = [w for w in json.loads(db.checked(path / "census.json", CENSUS))["records"] if w["start"] == 0x5d01af0]
    start = row["source_offset"]
    raw = db.checked(path / "bodies.bin", BODIES)[start:start+fmt["size"]]
    require(fmt["unit"] == row["cgu"] and fmt["symbol"] == row["symbol"] and
            digest(raw) == fmt["sha256"] == row["source_body_sha256"] and fmt["alignment"] == 16,
            "Wave 4 source")
    rels = fmt["relocations"]
    require([(p, k, 4, a) for p, k, _, a in rels] ==
            [(r["offset"], r["kind"], r["width"], r["addend"]) for r in row["relocations"]], "Wave 4 RELA")
    require(rels[1][2] == table["symbol"] and table["relocations"] == [[24, 1, adapter["symbol"], 0]],
            "sv1 references")
    # A smaller import budget preserves the vtable and its forwarding function in this fresh probe.
    alt = env.alt
    require(len(alt.data(18)) == 198 and len(env.tlsprobe.data(16)) == 512 and
            digest(alt.data(71)) == table["sha256"] and digest(alt.data(21)) == adapter["sha256"], "fixture variants")
    alternate = list(alt.relocations(18))
    require(len(alternate) == 4 and alternate[1][2][2] == 71 and
            [(k, a) for _, k, _, a in alternate] == [(k, a) for _, k, _, a in rels] and
            all(alternate[i][2][0] == rels[i][2] for i in (0, 2, 3)), "alternate references")
    require([(p, k, j, a) for p, k, (_, _, j, _), a in alt.relocations(71)] == [(24, 1, 21, 0)],
            "alternate adapter")
    function, = list(alt.relocations(21))
    require(url.symbol(function[2][0]) == url.symbol(adapter["relocations"][0][2]) and
            "openssl..error..Error$u20$as$u20$core..fmt..Debug" in function[2][0], "adapter forwards to Error")
    env.report["other_vector_variants"] = [[len(o.data(i)), digest(o.data(i))] for o, i in
                                           [(env.tlsprobe, 16), (alt, 18)]]
    env.fmt, env.vector = fmt, raw


def tables(env):
    p = env.tlsprobe
    sequence = [76, 78, 80, 82, 87, 89, 69, 71, 76, 78, 80, 82]
    raw = b"".join(p.data(i) for i in sequence)
    require(env.relro.count(raw) == 1, "unique SSL/ErrorStack/io vtable sequence")
    first = cursor = env.rbase+env.relro.index(raw)
    addresses, pointers, slots = {}, [], {}
    for n, i in enumerate(sequence):
        group = 0 if n < 4 else 1
        addresses[group, i] = cursor
        for pos, k, (sym, _, j, val), add in p.relocations(i):
            require(k == 1 and val == add == 0, "vtable pointer")
            target = env.relative[cursor+pos]
            if j in (76, 80, 87):
                require(target == addresses[group, j], "Display vtable")
            else:
                require(target in env.frames, "function pointer")
            slots[group, i, pos] = target
            pointers.append([cursor+pos, j or url.symbol(sym), target])
        cursor += len(p.data(i))
    extra = env.alt.data(71)
    require(env.relro[cursor-env.rbase:cursor-env.rbase+len(extra)] == extra, "adjacent reference Debug table")
    wrapper = env.relative[cursor+24]
    require(wrapper in url.candidates(env, env.alt, 21, env.scope), "adapter FDE")
    pointers.append([cursor+24, "alt-21", wrapper])
    env.table = addresses
    env.vector_table, env.wrapper = cursor, wrapper
    env.report["relro"] = dict(first=first, end=cursor+len(extra), sha256=digest(raw+extra),
                                sequence=sequence, pointers=pointers)
    placements = {}
    for g in (0, 1):
        for i, off, code in [(78, 56, 41), (78, 64, 33), (78, 80, 38), (82, 24, 47), (82, 48, 35)]:
            placements[slots[g, i, off]] = code
        require(all(slots[g, 78, off] == slots[g, 82, off] for off in (64, 80)), "description and provide")
        require(slots[g, 82, 72] == slots[0, 82, 48], "shared cause stub")
    for i, off, code in [(89, 24, 49), (89, 48, 51), (89, 72, 36), (69, 24, 55), (71, 24, 14)]:
        placements[slots[1, i, off]] = code
    # The three non-vtable calls from the selected methods use the unique source shapes in this interval.
    for i in (18, 20, 22):
        va, = url.candidates(env, p, i, env.scope)
        placements[va] = i
    require(len(placements) == 18 and all(va in url.candidates(env, p, i, env.scope)
                                          for va, i in placements.items()), "source/FDE shapes")
    env.placements = placements
    env.local = {i: va for va, i in placements.items() if i in (18, 20, 22)}
    env.local[16] = (env.frames[slots[1, 71, 24]]["end"]+15) & -16
    require(env.local[16] == 0x5d01af0, "last formatter alignment")
    env.report["missing_type_ids"] = [[slots[g, i, 56], code] for g, i, code in
                                      [(0, 82, 39), (1, 82, 39), (1, 89, 43)]]


def literals(env):
    c, p = env.core, env.tlsprobe
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    corepath = root / "libcore-120cbae4e86ec454.rlib"
    db.checked(corepath, uw.z.CORE)
    lib = uw.source_object(corepath)[1]
    groups = []

    def group(o, indices):
        raw = b"".join(o.data(i) for i in indices)
        require(env.ro.count(raw) == 1, "unique literal group")
        a = env.rb+env.ro.index(raw)
        groups.append([indices, a, len(raw), digest(raw)])
        positions = []
        for i in indices:
            positions.append(a)
            a += len(o.data(i))
        return positions

    index = list(range(1086, 1095))+[1097, 1106, 1107, 1108, 1109, 1111, 1117]
    positions = dict(zip(index, group(lib, index)))
    locations = {i: positions[j] for i, j in [(172, 1090), (173, 1091), (174, 1092), (176, 1109),
                                              (177, 1111), (179, 1117)]}
    locations[181] = group(lib, [1147, 1153, 1156])[1]
    literal = c.data(205)+b".{"+c.data(206)
    require(env.ro.count(literal) == 1, "decimal run followed by punctuation")
    locations[206] = env.rb+env.ro.index(literal)+len(literal)-1
    require(all(env.ro[a-env.rb:a-env.rb+len(c.data(i))] == c.data(i) for i, a in locations.items()), "core data")
    # All three RELATIVE pointers and the 48-byte raw table must agree.
    vtable = c.data(182)
    checks = []
    for pos, kind, (_, _, j, v), add in c.relocations(182):
        require(kind == 1 and v == add == 0, "PadAdapter slot")
        checks.append((pos, set(url.candidates(env, c, j))))
    candidates = [a-24 for a, t in env.relative.items() if t in checks[0][1]]
    address, = [a for a in candidates if env.relro[a-env.rbase:a-env.rbase+len(vtable)] == vtable
                and all(env.relative.get(a+pos) in choices for pos, choices in checks)]
    locations[182] = address
    env.report["pad_adapter"] = [address, [env.relative[address+pos] for pos, _ in checks]]
    env.constants = locations
    keys = [(0, 66), (0, 68), (0, 85), (0, 86), (1, 66), (1, 68), (1, 73), (1, 75), (1, 84)]
    env.local_data = dict(zip(keys, group(p, [i for _, i in keys])))
    demangler = env.rustc_demangle
    i, = [j for j, name in enumerate(demangler.names)
          if name == ".rodata.cst4" and b"for<" in demangler.data(j)]
    source = demangler.data(i)
    anchors = {word.hex(): env.rb+env.ro.index(word)
               for word in (source[k:k+4] for k in range(0, len(source), 4)) if env.ro.count(word) == 1}
    require(len(anchors) >= 3 and demangler.sec[i][9] == 4, "independent cst4 markers")
    lo, hi = min(anchors.values()), max(anchors.values())
    require(hi-lo < 1024, "small merge pool")
    env.report["merge_anchors"] = anchors
    words = {}
    require(p.sec[74][9] == 4 and p.sec[67][9] == 16, "merge widths")
    for v in (0, 4, 8):
        value = p.data(74)[v:v+4]
        words[v], = [a for a in range(lo-1024, hi+1024, 4) if env.ro[a-env.rb:a-env.rb+4] == value]
    io_type = p.data(67)[16:32]
    require(env.ro.count(io_type) == 1 and all(env.ro.count(p.data(67)[v:v+16]) == 0 for v in (0, 32)),
            "one shared std::io::Error TypeId, two missing OpenSSL TypeIds")
    env.words, env.io_type = words, env.rb+env.ro.index(io_type)
    env.report["literals"] = dict(groups=groups, constants=locations, merged_words=words, io_type=env.io_type)


def got(env, name):
    if name in env.got:
        return env.got[name]
    cases = [r for r in env.std if name == r["symbol"] or name in r.get("aliases", [])]
    if cases:
        r, = cases
        va = r["start"]
        require(digest(env.text[va-env.base:r["end"]-env.base]) == r["target_body_sha256"], "std helper")
    else:
        o, j, v = env.definitions[name]
        require(v == 0, "external helper")
        va, = url.candidates(env, o, j, env.slots)
    env.got[name], = env.slots[va]
    env.report.setdefault("got", {})[url.symbol(name)] = [va, env.got[name]]
    return env.got[name]


def source(env, va, i):
    g = int(va >= 0x5d01000)
    if va == env.local[16]:
        fmt = env.fmt
        for pos, k, name, add in fmt["relocations"]:
            if k == 9:
                dest = got(env, name)
            elif pos == 87:
                dest = env.vector_table
            else:
                o, j, value = env.definitions[name]
                require(o is env.core and value == 0, "sv1 bracket")
                dest = env.constants[j]
            yield pos, k, url.symbol(name), dest, add
        return
    obj = env.alt if va == env.wrapper else env.tlsprobe
    for pos, kind, (name, _, j, v), add in obj.relocations(i):
        require(kind in (2, 4, 9) and add == -4, "PC-relative field")
        if kind == 9:
            dest = got(env, name)
        elif not j:
            o, section, value = env.definitions[name]
            require(kind == 2 and o is env.core and not value, "core literal")
            dest = env.constants[section]
        elif kind == 4:
            dest = env.local[j]
        elif j in (69, 71, 78, 82):
            dest = env.table[g, j]
        elif j == 74:
            dest = env.words[v]
        elif j == 67:
            require(v == 16, "std::io::Error")
            dest = env.io_type
        else:
            dest = env.local_data[g, j]
        yield pos, kind, url.symbol(name or obj.names[j]), dest, add


def rebuild(args, tmp):
    env = load(args.target_dir)
    wave4(env)
    tables(env)
    literals(env)
    registry = json.loads(db.checked(args.registry, REGISTRY))["windows"]
    previous = {r["start"]: r for r in registry if r["start"] < END and r["end"] > FIRST}
    number = env.local[18]
    r = previous[number]
    require(r["source"]["body_sha256"] == r["target_body_sha256"] ==
            digest(env.text[number-env.base:r["end"]-env.base]), "existing numeric formatter")
    env.report["existing_formatter"] = [number, r["id"], r["target_body_sha256"]]
    methods = {**env.placements, env.wrapper: 21, env.local[16]: env.fmt["section"]}
    del methods[number]
    records, image = [], bytearray()
    for va, i in sorted(methods.items()):
        unit = "alt" if va == env.wrapper else "tlsprobe"
        if va == env.local[16]:
            unit, name, raw = env.fmt["unit"], env.fmt["symbol"], env.vector
        else:
            o = getattr(env, unit)
            require(o.sec[i][8] == 16 and o.names[i].startswith(".text."), "method alignment")
            name, raw = o.names[i][6:], o.data(i)
        details = list(source(env, va, i))
        fields = [(pos, dest, add) for pos, _, _, dest, add in details]
        code = db.prior.apply_pc32(raw, va, fields)
        end = env.frames[va]["end"]
        expected = env.text[va-env.base:end-env.base]
        require(code == expected and va+len(raw) == end, "raw mismatch at "+hex(va))
        controls = []
        for k, (pos, dest, add) in enumerate(fields):
            shifted = fields.copy()
            shifted[k] = (pos, dest+1, add)
            bad = db.prior.apply_pc32(raw, va, shifted)
            require(bad != expected, "shifted destination")
            controls.append([pos, digest(bad)])
        if not fields:
            bad = bytes([raw[0]^1])+raw[1:]
            require(bad != expected, "single bit corruption")
            controls.append([0, digest(bad)])
        prior = [r for r in previous.values() if r["start"] < end and r["end"] > va]
        if prior:
            old, = prior
            require(old["start"] == va and old["end"] == end and old["target_body_sha256"] == digest(code)
                    and old["source"]["body_sha256"] != digest(code), "one upgrade")
            identity = old["id"]
        else:
            identity = f"node115-openssl-error-{va:x}"
        build = dict(unit=unit, symbol=url.symbol(name), section_index=i, fields=details,
                     control_offset=controls[0][0], control_sha256=controls[0][1], controls=controls)
        records.append(dict(id=identity, component="foundation", dependency="vendored-crates" if "openssl.." in name
                            else "rust-core", status="upgrade" if prior else "new", start=va, end=end,
                            fde=env.frames[va]["fde"], offset=len(image), sha256=digest(code),
                            unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, expected)),
                            builds=[build]))
        image.extend(code)
    tail = [r for r in records if r["start"] >= TAIL]
    require(len(tail) == 6 and [r["start"] for r in tail] == sorted(a for a in env.scope if a >= TAIL), "full tail")
    layout = uw.z.align_text(tmp, tail, image, TAIL)
    require(layout == env.text[TAIL-env.base:END-env.base] and END in env.frames, "unmasked tail with padding")
    env.report.update(target_sha256=db.prior.TARGET, core_sha256=uw.z.CORE, std_census_sha256=uw.z.CENSUS,
                      lock_sha256=LOCK, registry_sha256=REGISTRY, wave4_sha256=CENSUS, wave4_bodies_sha256=BODIES,
                      sv1_sha256=SV1, code_bytes=len(image), code_sha256=digest(image), records=records,
                      source_placement_fields=["offset", "ELF relocation type", "symbol or section", "destination VA", "addend"],
                      text_layout=dict(start=TAIL, end=END, bytes=len(layout), sha256=digest(layout),
                                       padding=len(layout)-sum(r["end"]-r["start"] for r in tail)))
    # Keep existing windows as upgrades. The Wave 17 overlap checker treats a second
    # start/end pair in an evidence packet as a separate range claim.
    for record in records:
        if record["status"] == "upgrade":
            record["length"] = record.pop("end")-record["start"]
    return {"linked-code.bin": image, "linked-text.bin": layout,
            "linked-comparison.json": (json.dumps(env.report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target-dir", required=True, type=Path)
    parser.add_argument("--registry", required=True, type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, "changed "+name)
        print(digest(data), name)
