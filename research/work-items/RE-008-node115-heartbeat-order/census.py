"""RE-008, #3926. Offline comparison of the node 115 heartbeat row builder."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-re008-heartbeat-order-"
VA, END = 0x4d55380, 0x4d554f6
WORK = ROOT / "work"
# Expected object symbol stem, target transfer endpoint, optional GOT contents.
CALLS = {
    0x4d: ("SpecFromIter", 0x5b72830, None),
    0x75: ("dedup_by", 0x5b2cf00, None),
    0xb4: ("BTreeMap", 0x5169120, None),
    0xe7: ("shrink_to", 0x580ade0, None),
    0x11e: ("insertion_sort_shift_left", 0x53eb8e0, None),
    0x131: ("driftsort_main", 0x64eb268, 0x4f3ca90),
    0x16a: ("_rjem_sdallocx", 0x64df4a0, 0x635de30),
    0x172: ("_Unwind_Resume", 0x63f0a50, None),
}


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_model(deps, folder, variant):
    src = HERE / "src/main.rs"
    if variant:
        text = src.read_text(encoding="utf-8")
        if variant == "cutoff":
            text = text.replace("v.len() > 64", "v.len() > 63")
        else:
            # Inline the storage choice at source, as in the earlier experiment.
            start = text.index("        from_sorted_unique(v)")
            text = text[:start] + text[text.index("        if v.len() > 64"):]
        check(text != src.read_text(encoding="utf-8"), "control not applied")
        src = folder / "main.rs"
        src.write_text(text, encoding="utf-8")
    allocator, = deps.glob("libtikv_jemallocator-*.rlib")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
                    "-Coverflow-checks=yes", "-Crelocation-model=pie", "--crate-name=query",
                    "--emit=obj", "-Clto=thin", "-Ccodegen-units=16",
                    "--extern", f"tikv_jemallocator={allocator}",
                    "--extern", f"heartbeat_order={deps.parent / 'libheartbeat_order.rlib'}",
                    f"-Ldependency={deps}", src], cwd=folder, check=True)
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in folder.glob("query.query.*.o")]
    funcs = {s.name: (o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]}
    name, = [n for n in funcs if "4sort9normalize17h" in n]
    return funcs, name


def extract(funcs, name):
    obj, sym = funcs[name]
    section = obj.get_section(sym["st_shndx"])
    body = section.data()
    check(section.name == ".text." + name and sym["st_value"] == 0
          and sym["st_size"] == len(body), "not a whole function section")
    rel = obj.get_section_by_name(".rela" + section.name)
    rows = []
    if rel:
        tab = obj.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            rows.append(dict(offset=r["r_offset"], type=r["r_info_type"], width=4,
                             addend=r["r_addend"], symbol=tab.get_symbol(r["r_info_sym"]).name))
    return body, rows


def endpoint(data, addr, offset):
    return addr + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def agrees(source, target, rel):
    if len(source) != len(target) or not byte_progress.compare(source, target, rel)["relocation_qualified"]:
        return False
    return all(endpoint(target, VA, i) == dest for i, (_, dest, _) in CALLS.items())


def compare_unwind(obj, name, fde, read):
    frame = obj.get_section_by_name(".eh_frame").data()
    rel = obj.get_section_by_name(".rela.eh_frame")
    tab = obj.get_section(rel["sh_link"])
    names = {}
    for r in rel.iter_relocations():
        s = tab.get_symbol(r["r_info_sym"])
        check(r["r_info_type"] == 2 and not r["r_addend"], "frame relocation")
        names[r["r_offset"]] = s.name or obj.get_section(s["st_shndx"]).name
    check(names == {19: "DW.ref.rust_eh_personality", 40: ".text." + name,
                    49: ".gcc_except_table." + name}, "CIE and FDE links")
    cie = read(fde["cie"], 32)
    check(cie[:19] + cie[23:] == frame[:19] + frame[23:32], "CIE except personality")
    dest = read(fde["fde"], 52)
    check(int.from_bytes(dest[:4], "little") == 48 and len(frame) == 88
          and frame[44:49] == dest[12:17] and frame[53:84] == dest[21:]
          and frame[84:] == bytes(4), "FDE range, CFI and trailing DW_CFA_nop")
    lsda = obj.get_section_by_name(names[49]).data()
    check(len(lsda) == 28 and lsda[:4] == bytes.fromhex("ffff0116")
          and read(fde["lsda"], len(lsda)) == lsda, "LSDA")
    return dict(cfi_hex=dest[21:].hex(), lsda_hex=lsda.hex(), extra_source_nops=4)


def run(write):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "wrong target")
    print("RE-008 #115", SHA, flush=True)
    elf = ELFFile(io.BytesIO(data))
    def read(va, n):
        offset, = elf.address_offsets(va, n)
        return data[offset:offset+n]

    _, fdes = fde_extents.eh_frame_records(data)
    fde, = [f for f in fdes if f["start"] == VA]
    bounds = {f["start"]: f["end"] for f in fdes}
    check(fde["end"] == END and bounds[0x5a71e20] == 0x5a71ed9, "target ranges")
    caller = read(0x5a71ec3, 5)
    check(caller[0] == 0xe8 and endpoint(caller, 0x5a71ec3, 1) == VA, "heartbeat caller")
    target = read(VA, END-VA)
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(target, VA))
    check(ins[-1].address + ins[-1].size == END and
          [x.address + x.size - VA - 4 for x in ins if x.mnemonic == "call"] == list(CALLS),
          "complete decode and call positions")
    slots = {slot: val for _, slot, val in CALLS.values() if val}
    dynamic = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
               if a in slots and t == 8}
    check(dynamic == slots, "GOT RELATIVE")
    plt = read(0x63f0a50, 6)
    jump = endpoint(plt, 0x63f0a50, 2)
    table = elf.get_section_by_name(".rela.plt")
    entry, = [r for r in table.iter_relocations() if r["r_offset"] == jump]
    check(plt[:2] == b"\xff\x25" and entry["r_info_type"] == 7 and
          elf.get_section(table["sh_link"]).get_symbol(entry["r_info_sym"]).name == "_Unwind_Resume",
          "unwind jump slot")
    cache = WORK / "hb"
    subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--release", "--manifest-path",
                    HERE / "Cargo.toml", "-j", "5", "--locked", "--offline", "--target-dir", cache],
                   check=True)
    deps = cache / "release/deps"
    with tempfile.TemporaryDirectory(dir=WORK) as tmp:
        funcs, name = compile_model(deps, Path(tmp), None)
    body, rel = extract(funcs, name)
    check([r["offset"] for r in rel] == list(CALLS), "object relocation positions")
    helpers = {}
    for row in rel:
        i = row["offset"]
        token, dest, got = CALLS[i]
        check(token in row["symbol"] and row["type"] == (9 if got else 4)
              and row["addend"] == -4 and body[i:i+4] == bytes(4), "wrong RELA")
        row.update(endpoint=hex(dest), got_value=hex(got) if got else None)
        if dest in bounds and row["symbol"] in funcs:
            hbody, hr = extract(funcs, row["symbol"])
            n = bounds[dest] - dest
            helpers[hex(dest)] = dict(source_length=len(hbody), target_length=n)
            if n == len(hbody):
                helpers[hex(dest)].update(byte_progress.compare(hbody, read(dest,n), hr))
        print(f"+{i:#x} {token} -> {dest:#x}" + (f" -> {got:#x}" if got else ""))
    check(agrees(body, target, rel), "builder mismatch")
    for va in (0x5b2cf00, 0x5169120, 0x580ade0):
        check(helpers[hex(va)]["relocation_qualified"], "helper drift")
    stats = byte_progress.compare(body, target, rel)
    print("normalize", len(ins), "instructions", stats)
    print("helper checks", helpers)
    unwind = compare_unwind(funcs[name][0], name, fde, read)
    print("unwind", unwind)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        check(not agrees(body, bad, rel), f"accepted mutation +{i:#x}")
    check(not agrees(body, target[:-1], rel) and not agrees(body, target+b"\xcc", rel), "bounds")
    print("Rejected 374 single-byte mutations and both extent controls")
    controls = {}
    for variant in ("cutoff", "inline"):
        with tempfile.TemporaryDirectory(dir=WORK) as tmp:
            code, rows = extract(*compile_model(deps, Path(tmp), variant))
        check(not agrees(code, target, rows), variant)
        controls[variant] = dict(sha256=sha(code), length=len(code))
        if len(code) == len(target):
            controls[variant].update(byte_progress.compare(code, target, rows))
        print(variant, controls[variant])
    record = dict(start=VA, end=END, source_offset=0, symbol=name, fde=fde, caller_hex=caller.hex(),
                  target_body_sha256=sha(target), source_body_sha256=sha(body),
                  relocations=rel, comparison=stats, unwind=unwind, helpers=helpers, controls=controls)
    report = dict(target_sha256=SHA, records=[record])
    for path, content in [(HERE/"bodies.bin", body),
                          (HERE/"census.json", (json.dumps(report, indent=2)+"\n").encode())]:
        if write:
            path.write_bytes(content)
        check(path.read_bytes() == content, path.name)
    print("PASS", sha(body))


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    row = dict(id=WINDOW_PREFIX+"4d55380", component="consensus", target="node115",
               label="Heartbeat row ordering and ring/tree selection (0x4d55380)",
               start=VA, end=END, target_body_sha256=r["target_body_sha256"],
               source=dict(path=path, encoding="binary", offset=0, length=END-VA,
                           body_sha256=r["source_body_sha256"]),
               source_kind="first-party clean-room Rust rebuild (rustc 1.95.0 ThinLTO)",
               boundary_basis="Complete #115 .text FDE with heartbeat caller and whole normalize STT_FUNC",
               evidence=report, relocations=dict(path=report, pointer=["records",0,"relocations"]))
    return dict(windows=[row], evidence_sha256={path:bodies_sha, report:census_sha})


if __name__ == "__main__":
    run(sys.argv[1:] == ["--write"])
