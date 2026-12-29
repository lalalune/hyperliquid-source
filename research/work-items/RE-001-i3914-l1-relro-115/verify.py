"""RE-001 #3914. Resolve the eight open RELRO addresses from the #115 L1 inventory."""
import argparse
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INVENTORY = HERE.parent / "RE-001-node115-l1-shared-binary-inventory"
KEYS = HERE.parent / "RE-006-i3915-randomstate-localkeys"
TLS = HERE.parent / "RE-002-node115-clap-randomstate-tls-link"
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

EXPECTED_OFFLINE_LOG_EXACT = ['LocalKey pointer _ZN4core3ops8function6FnOnce9call_once17h90416117c121c5aaE _RNvNCNKNvNvMNtNtCsjrHSEGnQ3l9_3std4hash6randomNtBa_11RandomState3new4KEYS0s_023___RUST_STD_INTERNAL_VAL _ZN3std3sys12thread_local6native4lazy20Storage$LT$T$C$D$GT$16get_or_init_slow17h2720c716eefb1e5fE __tls_get_addr', 'bc3323e68d7cb73ad3cf32c7af2b3e5ca331d0f04e7b66fb56625763461a9fa4 probe.bin', 'f5c98257c6638d4190bfc27ae64ced7e9d4f254f77fdd06af479ceba01b8a8e1 records.json', 'node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7', '0x643b520 1 sites [0, 12, 4, 0] 32 raw bytes equal', '0x646eb38 5 sites [0, 24, 8, 0] 32 raw bytes equal', '0x649dbb8 1 sites [0, 24, 8, 0] 32 raw bytes equal', '0x641ce88 7 sites 0x1879450 45 raw bytes equal', '0x6420040 5 sites 0x1d92440 45 raw bytes equal', '0x64624c8 7 sites 0x3000c80 45 raw bytes equal', '0x647b330 1 sites 0x3f1a8a0 44 raw bytes equal', '0x64978f0 7 sites 0x484e0a0 45 raw bytes equal', 'test_inventory (test_l1_shared_relro_115.L1Relro.test_inventory) ... ok', 'test_layout_and_method_corruption (test_l1_shared_relro_115.L1Relro.test_layout_and_method_corruption) ... ok', 'test_other_accessor_with_same_slow_path (test_l1_shared_relro_115.L1Relro.test_other_accessor_with_same_slow_path) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 0.724s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TABLES = {
    # probe offset, drop (if present), Debug::fmt
    0x643B520: (0, None, 0x2786FB0),
    0x646EB38: (32, 0x38F7430, 0x3915460),
    0x649DBB8: (32, 0x4E50AA0, 0x4ECCED0),
}
WORDS = {
    # LocalKey accessor and out-of-line consumer
    0x641CE88: (0x1879450, 0x29AF3C0),
    0x6420040: (0x1D92440, 0x29AF3C0),
    0x64624C8: (0x3000C80, 0x3F13310),
    0x647B330: (0x3F1A8A0, 0x3F13310),
    0x64978F0: (0x484E0A0, 0x4F0A070),
}
UNWRAP = b"called `Result::unwrap()` on an `Err` value"


def require(cond, message):
    if not cond:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def rebuild():
    lk = runpy.run_path(str(KEYS / "localkeys.py"))
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
                        "--manifest-path", str(HERE / "probe/Cargo.toml"), "--target-dir", tmp,
                        "--lib", "--", "-Csymbol-mangling-version=v0", "--emit=obj"],
                       cwd=ROOT, check=True)
        obj, = (out / "release/deps").glob("l1_relro-*.o")
        lk["build"](out / "keys")
        pointer, name, callees = lk["probe_object"](out / "keys")
        require(pointer == (KEYS / "probe.bin").read_bytes() and
                any("RandomState3new4KEYS" in c for c in callees), "LocalKey probe")
        print("LocalKey pointer", name, *callees)
        return obj.read_bytes()


def extract(data):
    """Follow the two returning functions' section references, without anonymous indices."""
    elf = ELFFile(io.BytesIO(data))
    syms = elf.get_section_by_name(".symtab")
    relas = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    probe = b""
    methods = []
    for entry, expected in (("context_time", {24: ("4Time", "5Debug3fmt")}),
                            ("encoding_failure", {0: ("drop_in_place", "rmp_serde6encode5Error"),
                                                  24: ("rmp_serde..encode..Error", "Debug$GT$3fmt")})):
        code, = [i for i in relas if elf.get_section(i).name.endswith(entry)]
        ref, = relas[code].iter_relocations()
        sym = syms.get_symbol(ref["r_info_sym"])
        require((ref["r_info_type"], ref["r_addend"], sym["st_value"]) == (2, -4, 0), entry)
        idx = sym["st_shndx"]
        sec = elf.get_section(idx)
        require(sec.name.startswith(".data.rel.ro.") and sec["sh_size"] == 32 and
                sec["sh_addralign"] == 8, "vtable extent")
        slots = {}
        for r in relas[idx].iter_relocations():
            p = r["r_offset"]
            fn = syms.get_symbol(r["r_info_sym"])
            name = fn.name or elf.get_section(fn["st_shndx"]).name
            require(p in expected and p not in slots and r["r_info_type"] == 1 and
                    r["r_addend"] == fn["st_value"] == 0 and
                    all(token in name for token in expected[p]), "probe method")
            slots[p] = name
        require(slots.keys() == expected.keys(), "missing method")
        methods.append(dict(entry=entry, methods=slots))
        probe += sec.data()
    return probe, methods


def references(image):
    def rows(name):
        with (INVENTORY / name).open() as f:
            yield from csv.DictReader(f, delimiter="\t")

    wanted = {int(r["address"], 16): r for r in rows("data.tsv")
              if r["section"] == ".data.rel.ro" and not r["window"]}
    require(wanted.keys() == WORDS.keys() | TABLES.keys(), "inventory addresses")
    sites = {a: [] for a in wanted}
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    functions = list(rows("unwind.tsv"))
    require(len(functions) == len({r["start"] for r in functions}) == 923, "inventory size")
    for r in functions:
        start, size = int(r["start"], 16), int(r["bytes"])
        end = image.fdes[start]["end"]
        require(end == start + size, "caller FDE")
        cursor = start
        for p, n, mn, op in cs.disasm_lite(image.body(start, size), start):
            cursor = p + n
            if mn != "lea" or "rip" not in op:
                continue
            ins, = cs.disasm(image.body(p, n), p)
            va = cursor + ins.disp
            if va not in wanted:
                continue
            site = dict(caller=hex(start), lea=hex(p))
            if va in WORDS:
                call = image.body(cursor, 5)
                dest = cursor + 5 + struct.unpack_from("<i", call, 1)[0]
                require(cursor + 5 <= end and op.startswith("rdi,") and
                        call[0] == 0xe8 and dest == WORDS[va][1], "LocalKey consumer")
                site["consumer"] = hex(dest)
            elif va == 0x643B520:
                stores = list(cs.disasm(image.body(cursor, 24), cursor))
                require(op.startswith("r10,") and [x.op_str for x in stores[:3:2]] ==
                        ["qword ptr [rsp + 0x70], r10", "qword ptr [rsp + 0x80], r10"] and
                        all(x.mnemonic == "mov" for x in stores[:3]), "Time metadata pair")
            else:
                msg, table, loc, err, length, call = cs.disasm(image.body(p-7, 44), p-7, count=6)
                literal = p + msg.disp
                off = image._offset(".rodata", literal)
                location = loc.address + loc.size + loc.disp
                require(msg.mnemonic == "lea" and msg.op_str.startswith("rdi, [rip") and
                        table.address == p and op.startswith("rcx,") and
                        image.data[off:off+43] == UNWRAP and loc.op_str.startswith("r8, [rip") and
                        location in (0x646E9A8, 0x646E9C0, 0x649DA58) and
                        err.op_str.startswith("rdx, [rsp") and length.op_str == "esi, 0x2b" and
                        call.mnemonic == "call" and call.op_str.startswith("qword ptr [rip"),
                        "unwrap failure arguments")
                site.update(message=hex(literal), location=hex(location),
                            panic=image.slots[call.address + call.size + call.disp])
            sites[va].append(site)
        require(cursor == end, "incomplete decode " + hex(start))
    for va, calls in sites.items():
        require(len({c["caller"] for c in calls}) == int(wanted[va]["functions"]) and
                calls[0]["caller"] == wanted[va]["first_user"], "inventory users")
    return sites


def relative(image):
    section = image.secs[".rela.dyn"]
    p = section["offset"]
    result = {}
    for va, info, addend in struct.iter_unpack("<QQq", image.data[p:p+section["size"]]):
        if any(a-7 <= va < a+32 for a in TABLES) or any(a-7 <= va < a+8 for a in WORDS):
            require(info == 8 and va not in result, "unexpected dynamic relocation")
            result[va] = addend
    return result


def body(image, va, size):
    require(image.fdes[va]["end"] == va + size, "method FDE extent")
    return image.body(va, size)


def compare_table(image, va, rel, probe):
    index, drop, fmt = TABLES[va]
    start = image._offset(".data.rel.ro", va)
    actual = image.data[start:start+32]
    require(probe[index:index+32] == actual, "table bytes")
    slots = {a-va: dest for a, dest in rel.items() if va-7 <= a < va+32}
    require(slots == ({0: drop, 24: fmt} if drop else {24: fmt}), "table slots")
    if drop:
        body(image, drop, 70)
    method = body(image, fmt, 796 if drop else 293)
    return dict(address=hex(va), source_offset=index, words=list(struct.unpack("<4Q", actual)),
                target_body_sha256=digest(actual), fmt_sha256=digest(method),
                relocations=[dict(offset=p, width=8, kind=8, addend=q) for p, q in sorted(slots.items())])


def compare_words(image, rel, sites):
    prior = json.loads((KEYS / "records.json").read_bytes())
    other = json.loads((TLS / "linked-comparison.json").read_bytes())
    require(prior["target_sha256"] == other["target_sha256"] == SHA, "input target")
    pointers = {int(r["address"], 16): r for r in prior["records"]}
    raw = (TLS / "source-code.bin").read_bytes()
    witness = other["records"][0]
    fields = witness["fields"]
    require(digest(raw) == other["source_sha256"] and
            [f[:3] for f in fields] == [[3, 22, -4], [43, 22, -4], [51, 4, -4]] and
            fields[0][3] == fields[1][3] and "RandomState3new4KEYS" in fields[0][3] and
            "get_or_init_slow" in fields[2][3], "accessor object")
    link = runpy.run_path(str(TLS / "rebuild.py"))["link"]
    ref = witness["start"]
    tls, second, slow_ref = witness["bindings"]
    require(ref == 0x1668CE0 and tls == second == -1104 and
            link(ref, raw, fields, witness["bindings"]) == body(image, ref, 60), "TLS witness")
    base = body(image, slow_ref, 83)
    results = []
    for va, (accessor, consumer) in WORDS.items():
        p = image._offset(".data.rel.ro", va)
        prior_row = pointers[va]
        require({q: rel[q] for q in rel if va-7 <= q < va+8} == {va: accessor} and
                prior_row["accessor"] == hex(accessor) and
                image.data[p:p+8] == (KEYS / "probe.bin").read_bytes() == bytes(8), "accessor pointer")
        require(all(s["lea"] in prior_row["lea_referrers"] for s in sites[va]), "LocalKey site")
        # Consumer passes None and invokes the sole function pointer through [rax].
        require(body(image, consumer, 45)[:8] == bytes.fromhex("504889f831ffff10"), "consumer call")
        slow = int(prior_row["slow_path"], 16)
        callee = body(image, slow, 83)
        # Check the complete slow path including the absolute destination of its E8.
        require(base[:59] == callee[:59] and base[58] == 0xe8 and base[63:] == callee[63:] and
                slow_ref + struct.unpack_from("<i", base, 59)[0] ==
                slow + struct.unpack_from("<i", callee, 59)[0], "slow path")
        target = body(image, accessor, 60)
        placed = link(accessor, raw, fields, [tls, tls, slow])
        require(placed == target, "accessor placement")
        for wrong in ([tls+8, tls, slow], [tls, tls+8, slow], [tls, tls, slow_ref]):
            require(link(accessor, raw, fields, wrong) != target, "non-discriminating binding")
        results.append(dict(address=hex(va), accessor=hex(accessor), slow=hex(slow),
                            raw_equal_bytes=sum(a == b for a, b in zip(raw, target, strict=True)),
                            linked_sha256=digest(placed), sites=sites[va]))
    return results


def outputs(image, obj):
    require(uc.SHA256 == SHA, "target version")
    probe, methods = extract(obj)
    rel = relative(image)
    sites = references(image)
    tables = [dict(compare_table(image, va, rel, probe), sites=sites[va]) for va in TABLES]
    keys = compare_words(image, rel, sites)
    record = dict(issue=3914, target_sha256=SHA, probe_sha256=digest(probe),
                  objects=methods, tables=tables, keys=keys)
    return {"probe.bin": probe, "records.json": (json.dumps(record, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    path = HERE / "probe.o"
    data = rebuild() if args.rebuild or args.write else path.read_bytes()
    result = outputs(uc.load_target(), data)
    if args.write:
        path.write_bytes(data)
    for name, data in result.items():
        if args.write:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, name)
        print(digest(data), name)
    print("node #115", SHA, "Capstone", capstone.__version__)
    for r in json.loads(result["records.json"])["tables"] + json.loads(result["records.json"])["keys"]:
        print(r["address"], len(r["sites"]), "sites", r.get("accessor", r.get("words")),
              r.get("raw_equal_bytes", 32), "raw bytes equal")
