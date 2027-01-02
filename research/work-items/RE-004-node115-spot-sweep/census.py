"""RE-004 #3908. Spot account key sweep and local signal linkage."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re004-spot-sweep-"
VA, END = 0x2d2e980, 0x2d2ec8e
BASE = HERE.with_name("RE-004-node115-spot-trigger-removal")
spec = importlib.util.spec_from_file_location("stores", BASE / "census.py")
stores = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stores)
check, ref, views, sha = stores.check, stores.ref, stores.views, stores.sha
signal, prior = stores.signal, stores.prior


def build_delta(records, bodies_sha, census_sha):
    row, = records
    check(row["relocation_qualified"] and (row["start"], row["end"]) == (VA, END), "extent")
    body, report = [str(HERE.relative_to(ROOT) / f) for f in ("bodies.bin", "census.json")]
    window = dict(id=WINDOW_PREFIX + format(VA, "x"), component="assets", target="node115",
                  label="Spot TWAP collect both stores and signal each key (0x2d2e980)",
                  start=VA, end=END, target_body_sha256=row["target_body_sha256"],
                  source=dict(path=body, offset=0, length=END-VA, encoding="binary",
                              body_sha256=row["source_body_sha256"]),
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE and rustc STT_FUNC with corresponding CFI",
                  evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


def unwind(image, obj, frame, name):
    syms = obj.get_section_by_name(".symtab")
    refs = {}
    for rel in obj.get_section_by_name(".rela.eh_frame").iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        check(rel["r_info_type"] == 2 and not rel["r_addend"], "PC32 frame fields")
        refs[rel["r_offset"]] = sym.name or obj.get_section(sym["st_shndx"]).name
    pos, = [off-8 for off, label in refs.items() if label == ".text." + name]
    eh = obj.get_section_by_name(".eh_frame").data()
    cie = pos+4-struct.unpack_from("<I", eh, pos+4)[0]
    check(refs[cie+19] == "DW.ref.rust_eh_personality", "personality")
    check(refs[pos+17] == ".gcc_except_table." + name, "LSDA reference")
    sc, tc = signal.frame(eh, cie), signal.frame(image.blob, frame["cie"])
    sf, tf = signal.frame(eh, pos), signal.frame(image.blob, frame["fde"])
    lsda = obj.get_section_by_name(refs[pos+17]).data()
    native = ref.blob_at(image, frame["lsda"], len(lsda))
    same = sf[:4]+sf[12:17]+sf[21:] == tf[:4]+tf[12:17]+tf[21:]
    check(sc[:19]+sc[23:] == tc[:19]+tc[23:], "CIE")
    header = b"\xff\x9b\x1d" if frame["start"] == 0x2dfdc40 else b"\xff\xff\x01"
    check(lsda == native and lsda[:3] == header, "LSDA")
    print(hex(frame["start"]), "frame agreement", same, sf.hex(), tf.hex(), lsda.hex())
    return dict(source_cie=sc.hex(), target_cie=tc.hex(), source_fde=sf.hex(), target_fde=tf.hex(),
                cfi_equal=same, source_lsda=lsda.hex(), target_lsda=native.hex())


def find(objects, pattern):
    (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                   if pattern in s.name and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]]
    sec = obj.get_section(sym["st_shndx"])
    check(sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"], "symbol extent")
    return obj, sym.name, sec.data()


def collect(image, objects, frames, name):
    obj, symbol, raw = find(objects, name)
    va = 0x2369600
    result = stores.helper(objects, symbol, image, va)
    native = ref.blob_at(image, va, len(raw))
    check([e[2] for e in result["edges"]] == [
        "0x229bce0", "0x229e160", "0x64df498", "0x64df480", "0x64df508",
        "0x229bce0", "0x229e160", "0x231e050", "0x64df498", "0x64df4a0", "0x63f0a50"
    ], "collection edges")
    check(result["non_relocation_difference_offsets"] == [188, 189, *range(195, 207), 215],
          "first row copy")
    print("Collect", result["raw_equal_bytes"], len(raw), result["non_relocation_difference_offsets"])
    result.update(source_hex=raw.hex(), target_hex=native.hex(), frame=frames[va],
                  unwind=unwind(image, obj, frames[va], name))
    step, hint = [e[1] for e in result["edges"][:2]]
    check([e[1] for e in result["edges"][5:7]] == [step, hint], "repeated step and hint")
    for label, dest, role in [(step, 0x229bce0, "next"), (hint, 0x229e160, "size_hint")]:
        _, actual, data = find(objects, label)
        check(actual == label and role in label, role)
        start, end = image.exact_fde(dest)
        target = ref.blob_at(image, start, end-start)
        check(start == dest and (data == target) == (role == "size_hint"), role)
        result[role] = dict(symbol=label, frame=frames[dest], source_bytes=len(data), target_bytes=len(target),
                            source_sha256=sha(data), target_sha256=sha(target), raw_equal=data == target)
        print(role, hex(dest), len(data), len(target), data == target)
    return result


def analyze(directory):
    sys.path.insert(0, str(HERE.with_name("RE-004-node115-spot-signal-views")))
    import join
    join.caller.CALLS[0] = ("4both17h", 4, stores.BOTH)
    linked = join.join(directory)
    removal, data = stores.analyze(directory)
    check(data == (BASE / "bodies.bin").read_bytes(), "removal bodies")
    image = ref.x.load_image(expected=views.DIGEST)
    frames = {f["start"]: f for f in prior.eh_frame_records(image.blob, image.sections)[1]}
    base, text = image.text_bytes()
    sites = {VA: [0x2bf8c9a], 0x2369600: [0x2d2ebaf], 0x229bce0: [0x236961c, 0x2369745]}
    xrefs = {}
    for va in sites:
        signal.VA, signal.SITES = va, sites
        xrefs[hex(va)] = signal.incoming(text, base, frames)[va]
    check(xrefs[hex(VA)][0]["caller"] == 0x2bf8ae0, "caller")
    check(frames[VA]["end"] == END and image.exact_fde(VA) == (VA, END), "FDE")
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(directory.glob("view_probe*twap_views*rcgu.o.rcgu.o"))]
    obj, name, raw = find(objects, "5sweep17h")
    target = ref.blob_at(image, VA, END-VA)
    check(len(raw) == len(target), "sweep size")
    check(linked["signal"]["calls"][0]["symbol"] == ".text." + removal["records"][1]["symbol"],
          "local removal")
    check(linked["signal"]["calls"][0]["target"] == stores.BOTH, "removal destination")
    for row in removal["records"] + linked["views"]:
        _, _, code = find([obj], row["symbol"])
        check(sha(code) == row.get("source_body_sha256", row.get("body_sha256")), "callee body")
    result = stores.helper(objects, name, image, VA)
    fields = result.pop("fields")
    edges = []
    roles = [(560, 4, "SpecFromIterNested", 0x2369600), (679, 4, linked["signal_symbol"], 0x2d32af0),
             (713, 9, "_rjem_sdallocx", 0x64df4a0), (770, 9, "_rjem_sdallocx", 0x64df4a0),
             (778, 4, "_Unwind_Resume", 0x63f0a50)]
    rels = prior.references(obj, name)
    for edge, field, (off, kind, role, dest) in zip(result.pop("edges"), fields, roles, strict=True):
        check(field == dict(offset=off, width=4, kind=kind, addend=-4), "field")
        check(edge[0] == off and role in edge[1] and edge[2] == hex(dest), "binding")
        opcode = b"\xe8" if kind == 4 else b"\xff\x15"
        check(raw[off-len(opcode):off] == opcode, "call opcode")
        record = dict(site=hex(VA+off-len(opcode)), symbol=edge[1], binding=hex(dest))
        if off == 679:
            local, = obj.get_section_by_name(".symtab").get_symbol_by_name(role)
            check(local["st_info"]["bind"] == "STB_LOCAL" and local["st_shndx"] == rels[off][2]["st_shndx"],
                  "signal section")
            record.update(source_bytes=local["st_size"], target_bytes=750, relocation_qualified=False)
        elif off != 560:
            record.update(prior.bind(image, obj, objects, dest, rels[off]))
        edges.append(record)
    check(result["relocation_qualified"], "sweep")
    views.place(VA, raw, target, fields, edges)
    controls = views.controls(VA, raw, target, fields, edges)
    twin = 0x2d2ec90
    hits = views.matches(image, raw, fields)
    check(hits == [hex(VA), hex(twin)] and image.exact_fde(twin) == (twin, twin+len(raw)), "twins")
    other = ref.blob_at(image, twin, len(raw))
    excluded = [hex(signal.dest(other, twin, f["offset"])) for f in fields]
    check(excluded == ["0x2346690", "0x2d32de0"] + [e["binding"] for e in edges[2:]], "other calls")
    frame = unwind(image, obj, frames[VA], name)
    check(frame["cfi_equal"] and len(frame["source_lsda"]) == 40, "sweep unwind")
    print(hex(VA), result["raw_equal_bytes"], len(raw), controls, "excluded", hex(twin), excluded)
    row = dict(**frames[VA], **result, **controls, source_offset=0, symbol=name, relocations=fields,
               target_body_sha256=sha(target), source_body_sha256=sha(raw), edges=edges,
               unwind=frame, masked_text_hits=hits, uncredited_twin_bindings=excluded)
    collector = collect(image, objects, frames, edges[0]["symbol"])
    _, alt, _ = find([obj], "drop_in_place$LT$twap_views..Unknown")
    alt_body = stores.helper([obj], alt, image, 0x2dfdc40)
    check(alt_body["relocation_qualified"], "alternative code")
    alternative = unwind(image, obj, frames[0x2dfdc40], alt)
    return dict(target=views.DIGEST, xrefs=xrefs, records=[row], collector=collector,
                alternative_unwind=alternative), raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("objects", type=Path)
    parser.add_argument("--generate", action="store_true")
    args = parser.parse_args()
    report, body = analyze(args.objects)
    for filename, data in [("bodies.bin", body), ("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode())]:
        if args.generate:
            (HERE / filename).write_bytes(data)
        check((HERE / filename).read_bytes() == data, filename)
        print(filename, sha(data))
