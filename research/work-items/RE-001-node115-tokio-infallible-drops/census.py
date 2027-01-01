"""RE-001 #3929, static Tokio stage cleanup in node #115."""
import argparse
import csv
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SUPPORT = HERE.parent / "RE-001-node115-book-entry-visitors/census.py"
lib = runpy.run_path(str(SUPPORT))
sha, check, destination, incoming, twins, unwind, compare, frames_of, reject = (
    lib[k] for k in "sha check destination incoming twins unwind compare eh_frame_records rejected".split())
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

WINDOW_PREFIX = "node115-tokio-infallible-drops-"
HARNESS = HERE.parent / "RE-010-node115-l1-shared-hash-byte-matches/harness"
TASK = HERE.parent / "RE-011-i3922-permit-wait/harness"
CARGO = "cargo +1.95.0 build --offline --locked --release -j3"
FLAGS = "-Csave-temps -Csymbol-mangling-version=v0"
BUILD = ("rustc +1.95.0 --edition=2021 -O -Ccodegen-units=16 -Coverflow-checks=yes "
         "-Csymbol-mangling-version=v0 -Clto=thin -Csave-temps -Clinker=true")
INNER = 0x15c2d00
RX, TIMER, HANDLE = 0x64dfe48, 0x1472b90, 0x1471ba0
STAGE, CURRENT, MULTI, TRAILER, JOB = 0x146b9f0, 0x146e210, 0x146e760, 0x1471d30, 0x1472e30
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0
FIRST, HOOK, SECOND = 0x64dfdb8, 0x64dfdc0, 0x64dfdc8
GOT = {RX: 0x15c2d00, FREE: 0x635de30, PANIC: 0x1680cab, FIRST: 0x5ce86d0, HOOK: 0x5ce8580, SECOND: 0x5ce8da0}
SITES = {JOB: [0x146ba58,0x146e23f,0x146e78f], STAGE: [0x146e322,0x146e872,0x1474f8b],
         CURRENT: [0x1477060,0x147f129,0x1482137,0x1488bfd],
         MULTI: [0x1478ca0,0x147fd5c,0x14826d7,0x1489edd]}
COMMON = [JOB, FREE, HOOK, FREE, FREE, STAGE, TRAILER, PANIC, PANIC, HOOK, FREE, RESUME, PANIC]
SLOTS = {JOB: [SECOND,FREE,RX,FREE,RX,FIRST,TIMER,FREE,FREE,TIMER,PANIC,FREE,
               RX,PANIC,RX,FREE,RESUME,PANIC],
         STAGE: [FREE, JOB, FREE, RESUME], CURRENT: [FIRST]+COMMON, MULTI: [SECOND]+COMMON,
         TRAILER: [HOOK, HOOK, RESUME, PANIC], HANDLE: [SECOND, FIRST],
         INNER: [FREE,FREE,FREE,FREE,RESUME]}
NAMES = {RX: "7oneshot5Inner", TIMER: "7runtime5Timer", STAGE: "9CoreStage", JOB: "3job0", TRAILER: "7Trailer",
         FIRST: "14current_thread", SECOND: "12multi_thread", HOOK: "10task_hooks",
         FREE: "_rjem_sdallocx", RESUME: "_Unwind_Resume", PANIC: "panic_in_cleanup"}
LABELS = {JOB: "core drop_in_place 232-byte async job with oneshot Receiver and nested sleep",
          STAGE: "core drop_in_place Tokio Stage, 232-byte future, uninhabited output representative",
          CURRENT: "Tokio raw::dealloc 232-byte future, scheduler slot 0x64dfdb8",
          MULTI: "Tokio raw::dealloc 232-byte future, scheduler slot 0x64dfdc8"}


def build(deps, allocator, control=False):
    jem, = allocator.glob("libtikv_jemallocator-*.rlib")
    tokio, = deps.glob("libtokio-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as out:
        flags = ["--cfg","control"] if control else []
        args = ["-L", f"dependency={deps}", "-L", f"dependency={allocator}",
                "--extern", f"tokio={tokio}", "--extern", f"tikv_jemallocator={jem}"]
        subprocess.run(BUILD.split()[:-3]+args+["--crate-type=rlib", "-Clinker-plugin-lto",
                       "-Cembed-bitcode=yes", "carrier.rs", "--out-dir", out], cwd=HERE, check=True)
        subprocess.run(BUILD.split()+flags+args+["--extern", f"carrier={out}/libcarrier.rlib",
                       "probe.rs", "--out-dir", out], cwd=HERE, check=True)
        return {p.name: p.read_bytes() for p in Path(out).glob("probe.*.rcgu.o")
                if p.name.startswith(("probe.probe.", "probe.carrier."))}


def select(objects):
    result = {}
    for key, obj in sorted(objects.items()):
        elf = ELFFile(BytesIO(obj))
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            if "4task3raw7dealloc" in sym.name and "3job0" in sym.name:
                a = CURRENT if "14current_thread" in sym.name else MULTI
                check(NAMES[SLOTS[a][0]] in sym.name, "scheduler")
            elif "7oneshot5Inner" in sym.name and "9drop_slow" in sym.name and "6String" in sym.name:
                a = INNER
            elif "drop_in_placeNCNv" in sym.name and "3job0" in sym.name:
                a = JOB
            elif "4core5Stage" in sym.name and "drop_in_place" in sym.name:
                a = STAGE
            elif "7runtime6handle6Handle" in sym.name and "drop_in_place" in sym.name:
                a = HANDLE
            elif "4core7Trailer" in sym.name and "drop_in_place" in sym.name:
                a = TRAILER
            else:
                continue
            if a in result:
                prior, old = result[a]
                check(prior.get_section(old["st_shndx"]).data() == elf.get_section(sym["st_shndx"]).data(),
                      "inconsistent duplicate")
            else:
                result[a] = elf, sym
    check(result.keys() == SLOTS.keys(), "missing symbol")
    return result


def metadata_for(elf, sym, frame, data):
    if frame["start"] != HANDLE:
        return unwind(elf,sym,frame,data)
    tab = elf.get_section_by_name(".symtab")
    r, = [r for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
          if tab.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
    check(r["r_info_type"] == 2 and r["r_addend"] == 0, "frame relocation")
    src = lib["frame_at"](elf.get_section_by_name(".eh_frame").data(),r["r_offset"]-8)
    dst = lib["frame_at"](data,frame["fde"])
    check(frame["lsda"] is None and src[12:17] == dst[12:17] == struct.pack("<IB",43,0)
          and src[17:].rstrip(b"\0") == dst[17:].rstrip(b"\0"), "CFI")
    return dict(object_frame=src.hex(),target_frame=dst.hex())


def analyze(data, objects):
    _, frames = frames_of(data)
    index = {f["start"]: f for f in frames}
    node = ELFFile(BytesIO(data))
    text = node.get_section_by_name(".text")
    base, code = text["sh_addr"], text.data()

    def read(a, n):
        i, = node.address_offsets(a)
        return data[i:i+n]

    dyn = {a: v for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
           if k == 8}
    plt = {a: node.get_section_by_name(".dynsym").get_symbol(k >> 32).name
           for a, k, v in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.plt").data())}
    check(dyn[FREE] == 0x635de30 and dyn[PANIC] == 0x1680cab and read(RESUME, 2) == b"\xff\x25" and
          plt[lib["common"]["rel32"](read(RESUME, 6), RESUME, 2)] == "_Unwind_Resume", "panic or resume")

    with lib["LEDGER"].open() as f:
        eligible = {int(r["start_va"], 16): int(r["end_va"], 16)
                    for r in csv.DictReader(f, delimiter="\t") if not r["same_neighbour_attribution_inference"]}
    functions = select(objects)
    check(all(dyn[k] == v for k,v in GOT.items()), "GOT addends")
    check(index[JOB]["end"] == 0x14730f3, "future drop extent")
    stage_controls = []
    timer_lengths = set()
    blob, records, helpers = b"", [], []
    for a, slots in SLOTS.items():
        elf, sym = functions[a]
        frame = index[a]
        tab = elf.get_section_by_name(".symtab")
        sec = elf.get_section(sym["st_shndx"])
        body = sec.data()
        check(len(body) == sym["st_size"] == frame["end"]-a and sym["st_value"] == 0, "compiler extent")
        masks, labels = [], []
        table = elf.get_section_by_name(".rela"+sec.name)
        for r, slot in zip(table.iter_relocations(), slots, strict=True):
            off = r["r_offset"]
            ref = tab.get_symbol(r["r_info_sym"])
            label = ref.name or elf.get_section(ref["st_shndx"]).name
            kind = 9 if slot in GOT else 4
            check(r["r_info_type"] == kind and r["r_addend"] == -4 and NAMES[slot] in label and
                  body[off:off+4] == bytes(4), "unexpected compiler field")
            check(body[off-1] in (0xe8,0xe9) if kind == 4 else body[off-2:off] in
                  (b"\xff\x15", b"\xff\x25"), "operand encoding")
            if slot in (FIRST,SECOND,HOOK,RX):
                check("9drop_slow" in label, "Arc")
            if slot == TIMER:
                timer_lengths.add(elf.get_section(ref["st_shndx"]).data_size)
            if slot == RX:
                check(label == functions[INNER][1].name, "shared receiver release")
            if slot == JOB:
                check(label.removeprefix(".text.").split(".llvm.")[0] == functions[JOB][1].name.split(".llvm.")[0],
                      "future symbol "+label)
            if slot == STAGE:
                other = elf.get_section(ref["st_shndx"])
                other_masks = [dict(offset=x["r_offset"],width=4,kind=x["r_info_type"],addend=x["r_addend"])
                               for x in elf.get_section_by_name(".rela"+other.name).iter_relocations()]
                candidate = compare(other.data(),read(STAGE,162),other_masks)
                check(not candidate["relocation_qualified"], "CoreStage negative")
                stage_controls.append(dict(symbol=label,body=other.data().hex(),fields=other_masks,**candidate))
            masks.append(dict(offset=off, width=4, kind=kind, addend=-4))
            labels.append(label)
        copies = twins(code, base, body, masks, frames)
        calls = []
        if a in SITES:
            check(dict(start=a, slots=slots) in copies, "FDE match")
            check(eligible[a] == frame["end"], "S3 extent")
            calls = incoming(code, base, a, frames)
            check([r["site"] for r in calls] == SITES[a], "caller")
        raw = read(a, len(body))
        metrics = compare(body, raw, masks)
        check(metrics["relocation_qualified"], "mismatch")
        reject(compare, body[:-1], raw, masks)
        for i in range(len(body)):
            if any(m["offset"] <= i < m["offset"]+4 for m in masks):
                continue
            bad = bytearray(raw)
            bad[i] ^= 1
            check(not compare(body, bad, masks)["relocation_qualified"], "mutation accepted")
        for mask, slot in zip(masks, slots, strict=True):
            off = mask["offset"]
            destination(raw, a, off, slot)
            bad = bytearray(raw)
            bad[off] ^= 1
            reject(destination, bad, a, off, slot)
        metadata = metadata_for(elf, sym, frame, data)
        damage = bytearray(data)
        for off in ([frame["fde"]+12] if a == HANDLE else [frame["lsda"],frame["fde"]+21]):
            damage[off] ^= 1
            reject(metadata_for, elf, sym, frame, damage)
            damage[off] ^= 1

        result = dict(**frame, **metadata, **metrics, callers=calls, matching_shapes=copies,
                      relocations=masks, symbols=labels, destinations=slots, symbol=sym.name,
                      target_body_sha256=sha(raw), source_body_sha256=sha(body), source_offset=len(blob))
        (records if a in SITES else helpers).append(result)
        blob += body

    check(helpers[1]["symbols"] == [records[3]["symbols"][0], records[2]["symbols"][0]],
          "Handle and raw::dealloc scheduler bindings")
    check(timer_lengths == {207} and index[TIMER]["end"]-TIMER == 136, "Timer control")
    return dict(records=records, helpers=helpers, got=GOT, timer_control=[207,136], core_stage_controls=stage_controls,
                resume_plt="_Unwind_Resume"), blob


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / f) for f in ("bodies.bin", "census.json")]
    windows = []
    for i, r in enumerate(records):
        check(r["relocation_qualified"], "unqualified")
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        windows.append(dict(id=WINDOW_PREFIX + format(r["start"], "x"),
                            label=LABELS[r["start"]],
                            component="foundation", dependency="rust-core" if r["start"] in (JOB, STAGE) else "vendored-crates", target="node115",
                            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                            source=dict(path=code, offset=r["source_offset"], length=r["bytes"],
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            source_kind="Tokio 1.53.1 and rustc 1.95.0 with a layout representative",
                            boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                            evidence=evidence, relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register_drops():
    from register_census_delta import register
    root = ROOT / "research/byte-windows.json"

    register(HERE)
    reg = json.loads(root.read_bytes())
    rows = reg["windows"][-len(SITES):]
    check([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a in SITES], "registration")
    del reg["windows"][-len(SITES):]
    for dep, part in (("rust-core","02"), ("vendored-crates","05")):
        shard = ROOT / f"research/byte-windows/dep-{dep}-{part}.json"
        check(str(shard.relative_to(ROOT)) in reg["shards"], "missing shard")
        doc = json.loads(shard.read_bytes())
        doc["windows"].extend(w for w in rows if w["dependency"] == dep)
        shard.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    root.write_text(json.dumps(reg, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--generate", action="store_true")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--target-dir", type=Path, default=ROOT/"work/tokio-infallible-deps")
    args = parser.parse_args()
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == DIGEST, "wrong target")
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    check("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "wrong compiler")

    out = args.target_dir.resolve()
    for manifest, folder, pkg in ((HARNESS, out, "tikv-jemallocator"), (TASK, out/"async-task", "tokio")):
        subprocess.run(CARGO.split()+["-p",pkg,"--target-dir", folder], cwd=manifest,
                       env=dict(os.environ, RUSTFLAGS=FLAGS), check=True)
    allocator, deps = out/"release/deps", out/"async-task/release/deps"
    objects = build(deps, allocator)
    check(objects == build(deps, allocator), "different objects")
    doc, blob = analyze(data, objects)
    negative = select(build(deps, allocator, True))
    lengths = [negative[a][1]["st_size"] for a in SITES]
    check(lengths == [707, 169, 379, 379], "unit output negative")
    files = [HERE/"probe.rs", HERE/"carrier.rs", SUPPORT, lib["HELPERS"], lib["LEDGER"],
             HARNESS/"Cargo.lock", HARNESS/"Cargo.toml", TASK/"Cargo.lock", TASK/"Cargo.toml"]
    doc.update(target_sha256=DIGEST, compiler=version, rustc=BUILD, cargo=CARGO, rustflags=FLAGS,
               unit_output_lengths=lengths,
               builds=2, object_sha256={k: sha(v) for k, v in sorted(objects.items())},
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files})
    for name, payload in (("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.generate:
            (HERE/name).write_bytes(payload)
        check((HERE/name).read_bytes() == payload, "stale "+name)
    print("RE-001 #3929 #115", DIGEST)

    print("two identical sets of probe objects")
    for r in doc["records"] + doc["helpers"]:
        print(hex(r["start"]), r["raw_equal_bytes"], "/", r["bytes"], "raw equal,",
              len(r["relocations"]), "fields, no other differences")
    print("Unit output negative", lengths)
    print("passed one-bit changes, redirects, truncation, CFI and LSDA controls")
    if args.register:
        register_drops()
