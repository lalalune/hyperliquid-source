"""Verify all RocksDB and Snappy FDEs outside the initial source link, including TLS relaxations."""
import argparse
from collections import Counter
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
MAIN = PACKET.parent / "RE-002-node115-rocksdb-snappy-source-link"
WAVE3 = PACKET.parent / "RE-002-node115-native-libs-wave3-tls-census/census.json"
CENSUS = "90a128066e20f5db014047d393de61b8cd505692abcdbdc83f79ed0717c471d5"
TEMPLATE = "ec2736ce5e82ecfa3243a39ed99f7f132a629fc4fbb44dca647d70afca48d8b0"
PASS = "879ff78e48e16b3e28a4a4af1fe17bba9912e01b4b9696e77de6dc11224920bd"
if sha256((MAIN / "rebuild.py").read_bytes()).hexdigest() != PASS:
    raise ValueError("initial source link changed")
db = SimpleNamespace(**runpy.run_path(str(MAIN / "rebuild.py")))
require, digest, align = db.require, db.digest, db.align


def popcount(text, base):
    directory = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()
    library = Path(directory) / "libcompiler_builtins-27cfc16bdf3bb694.rlib"
    db.checked(library, "c2ab63385e3ed4a2b5e9f2dcb58b84bf77c1365a2afb0da0ff528751359af486")
    name = "45c91108d938afe8-popcountdi2.o"
    obj = db.Object(subprocess.check_output(["ar", "p", library, name]))
    idx = obj.byname[".text.__popcountdi2"]
    raw = obj.data(idx)
    require(not obj.relocations(idx) and text.count(raw) == 1, "unique external popcount helper")
    return dict(member=name, start=base + text.index(raw), bytes=len(raw), sha256=digest(raw))


def tls_placements(elf, objects, mapped):
    """Fit the trailing TLS data by object alignment. Keep both legal TBSS packings for comparison."""
    tls, = [s for s in elf.iter_segments() if s["p_type"] == "PT_TLS"]
    td = elf.get_section_by_name(".tdata")
    tb = elf.get_section_by_name(".tbss")
    require(tls["p_filesz"] == td["sh_size"] and tls["p_memsz"] == td["sh_size"] + tb["sh_size"],
            "TLS alignment or segment extent")
    thread_pointer = align(tls["p_memsz"], tls["p_align"])
    initialized = td.data()
    tsd = db.checked(PACKET / "tsd-template.bin", TEMPLATE)
    require(initialized.endswith(tsd) and initialized.count(tsd) == 1, "jemalloc TLS initializer")
    tsd_pos = len(initialized) - len(tsd)
    tdata, = [key for key in mapped if objects[key[0]].names[key[1]].startswith(".tdata.")]
    unit, index = tdata
    value = objects[unit].data(index)
    require(len(value) == 1 and objects[unit].names[index] == ".tdata._ZN7rocksdb10perf_levelE",
            "RocksDB TLS initializer")
    perf, = [p for p in range(tsd_pos - 8, tsd_pos)
             if initialized[p:tsd_pos] == value + bytes(tsd_pos - p - 1)]
    entries = sorted((v, u, i) for (u, i), v in mapped.items()
                     if objects[u].names[i].startswith(".tbss."))
    require(len(entries) == 11, "RocksDB uninitialized TLS sections")
    candidates = []
    for start in range(td["sh_size"], tls["p_memsz"]):
        layout = {tdata: perf - thread_pointer}
        cursor = start
        for _, u, i in entries:
            section = objects[u].sec[i]
            cursor = align(cursor, section[8])
            layout[u, i] = cursor - thread_pointer
            cursor += section[5]
        if cursor == tls["p_memsz"] and layout[entries[0][1:]] == start - thread_pointer:
            candidates.append(layout)
    early, late = candidates
    dynsym = elf.get_section_by_name(".dynsym")
    slots = {dynsym.get_symbol(r["r_info_sym"]).name: r["r_offset"]
             for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 18}
    require(set(slots) == {"_ZSt15__once_callable", "_ZSt11__once_call"}, "external TLS slots")
    report = dict(filesz=td["sh_size"], memsz=tls["p_memsz"], alignment=tls["p_align"], jemalloc_start=tsd_pos,
                  template_sha256=TEMPLATE, tpoff64_slots=slots,
                  sections=[dict(unit=u, section=objects[u].names[i], size=objects[u].sec[i][5],
                                 alignment=objects[u].sec[i][8], chosen=late[u, i], alternate=early[u, i])
                            for u, i in late])
    return late, early, slots, report


def function(unit, i, va, env, counts):
    obj = env.objects[unit]
    raw = obj.data(i)
    result = bytearray(raw)
    negative_offset = None
    fields = []
    tls_sites = []
    relocs = iter(obj.relocations(i))
    for off, kind, (symbol, _, owner, value), addend in relocs:
        name = symbol or obj.names[owner]
        if kind in (19, 20):
            # The complete pair is consumed by the x86-64 TLS relaxation.
            call, typ, (callee, _, _, _), extra = next(relocs)
            require(typ == 4 and callee == "__tls_get_addr" and addend == extra == -4,
                    "paired TLS resolver call")
            if kind == 20:
                require(call == off + 5 and raw[off-3:off+9].hex() == "488d3d00000000e800000000",
                        "TLSLD input")
                result[off-3:off+9] = bytes.fromhex("66666664488b042500000000")
                fields.append([off, kind, name, 0, addend])
                counts["TLSLD_to_LE"] += 1
                continue
            require(call == off + 8 and raw[off-4:off+12].hex() == "66488d3d00000000666648e800000000",
                    "TLSGD input")
            if symbol in env.slots:
                target = env.slots[symbol]
                result[off-4:off+8] = bytes.fromhex("64488b042500000000480305")
                delta = target - va - off - 12
                counts["TLSGD_to_IE"] += 1
            else:
                target = env.tls_symbols[symbol]
                result[off-4:off+8] = bytes.fromhex("64488b042500000000488d80")
                delta = target
                tls_sites.append((off + 8, env.alt_symbols[symbol]))
                counts["TLSGD_to_LE"] += 1
            struct.pack_into("<i", result, off + 8, delta)
            field = off + 8
        elif kind == 21:
            target = env.tls[unit, owner] + value
            struct.pack_into("<i", result, off, target + addend)
            tls_sites.append((off, env.alt_tls[unit, owner] + value + addend))
            counts["DTPOFF32_to_TPOFF32"] += 1
            field = off
        else:
            require(kind in (2, 4, 9, 42), "unexpected code fixup")
            opcode = raw[off-2] if kind == 42 else None
            target, mode = db.bind(unit, obj, symbol, owner, value, kind, opcode, env.locations, env.public,
                                   env.pools, env.helpers, env.plt, env.got, env.slot_addresses)
            if mode == "direct" and kind == 42:
                require(opcode == 0x8b and raw[off-1] & 0xc7 == 5, "local MOV")
                result[off-2] = 0x8d
            struct.pack_into("<i", result, off, target + addend - va - off)
            counts[f"{kind}_{mode}"] += 1
            field = off
        fields.append([off, kind, name, target, addend])
        if negative_offset is None:
            negative_offset = field
    alternate = bytearray(result)
    for pos, value in tls_sites:
        struct.pack_into("<i", alternate, pos, value)
    corrupt = bytearray(result)
    if negative_offset is None:
        require(not fields, "no displacement for negative control")
        corrupt[0] ^= 1
    else:
        delta, = struct.unpack_from("<i", result, negative_offset)
        struct.pack_into("<i", corrupt, negative_offset, delta + 1)
    build = dict(unit=unit, symbol=obj.names[i][6:], section_index=i, fields=fields,
                 control_offset=negative_offset, control_sha256=digest(corrupt))
    return raw, bytes(result), bytes(alternate), bytes(corrupt), build


def rebuild(args, tmp):
    db.check_lock()
    node = db.checked(db.ROOT / "artifacts/node/115/hl-node", db.prior.TARGET)
    elf = ELFFile(io.BytesIO(node))
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    ts, rs = elf.get_section_by_name(".text"), elf.get_section_by_name(".rodata")
    text, base, ro, rb = ts.data(), ts["sh_addr"], rs.data(), rs["sh_addr"]
    rows, helpers = db.read_censuses()
    tls_rows = {r["start"]: r for r in json.loads(db.checked(WAVE3, CENSUS))["records"]
                if r["crate"] == "librocksdb-sys"}
    require(len(tls_rows) == 308 and not set(tls_rows).intersection(rows), "wave 3 scope")
    linked, objects, mapped, merged = db.probe(args.rdb_dir.resolve(), tmp)
    placed, reverse, shift = db.linked_text(objects, mapped, rows, frames)
    plt, got, relative = db.prior.imports(elf)
    helpers["__dso_handle"], = [p for p, v in relative.items() if p == v]
    db.add_helpers(args, helpers, plt, frames, text, base)
    witness = popcount(text, base)
    helpers["__popcountdi2"] = witness["start"]
    locations, _ = db.data_addresses(elf, linked, objects, mapped, merged, placed, relative, shift, ro, rb)
    pools, _ = db.merge_addresses(linked, merged, ro, rb)
    slot_addresses = db.got_slots(elf, relative)
    tls, alt_tls, slots, tls_report = tls_placements(elf, objects, mapped)
    env = SimpleNamespace(objects=objects, public=db.symbol_locations(objects, locations),
                          tls=tls, alt_tls=alt_tls, tls_symbols=db.symbol_locations(objects, tls),
                          alt_symbols=db.symbol_locations(objects, alt_tls), slots=slots,
                          locations=locations, pools=pools, helpers=helpers, plt=plt, got=got,
                          slot_addresses=slot_addresses)
    # Keep LLD's own alignment gaps. Every FDE will be replaced by separately linked source.
    whole = bytearray(linked.get_section_by_name(".text").data())
    start = min(reverse)
    require(start == db.bounds(linked, ".text")[0] + shift, "linker text start")
    previous, matched, *_ = db.compare(rows, objects, reverse, frames, text, base, locations,
                                       pools, helpers, plt, got, slot_addresses)
    require(digest(previous) == "d98e8243f6bb2c50b590be48b2aaed5778e8de93cb669fd6748daa71e0fab0cf",
            "earlier source comparison")
    for r in matched:
        off, size = r["offset"], r["end"] - r["start"]
        whole[r["start"]-start:r["end"]-start] = previous[off:off+size]
    for va, row in rows.items():
        if row["raw_equal"]:
            u, i = reverse[va]
            whole[va-start:row["end"]-start] = objects[u].data(i)
    records, image, counts = [], bytearray(), Counter()
    rejected = []
    alternate_text = bytearray(whole)
    for va, (unit, i) in sorted(reverse.items()):
        if va in rows:
            continue
        raw, linked_body, alternate, corrupt, build = function(unit, i, va, env, counts)
        end = va + len(raw)
        target = text[va-base:end-base]
        require(end == frames[va]["end"] and linked_body == target and corrupt != target, "FDE " + hex(va))
        if va in tls_rows:
            row = tls_rows[va]
            require(row["end"] == end and digest(raw) == row["source_body_sha256"] and
                    digest(target) == row["target_body_sha256"], "wave 3 body hash " + hex(va))
            identifier = row["id"]
        else:
            identifier = f"node115-rocksdb-link-{va:x}"
        records.append(dict(id=identifier, start=va, end=end, offset=len(image), fde=frames[va]["fde"],
                            sha256=digest(linked_body), unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(x == y for x, y in zip(raw, target)), builds=[build]))
        whole[va-start:end-start] = linked_body
        alternate_text[va-start:end-start] = alternate
        if alternate != linked_body:
            rejected.append(dict(start=va, sha256=digest(alternate),
                                 differences=[j for j, (x, y) in enumerate(zip(alternate, linked_body)) if x != y]))
        image.extend(linked_body)
    require(len(records) == 2995 and all(va in reverse for va in tls_rows), "coverage partition")
    require(whole == text[start-base:start-base+len(whole)], "whole RocksDB and Snappy text range")
    require(whole != alternate_text and rejected, "earlier TLS alignment control accepted")
    full_size = sum(frames[v]["end"] - v for v in reverse)
    repeats = Counter(r["sha256"] for r in records)
    report = dict(target_sha256=db.prior.TARGET, first_link_sha256=PASS,
                  wave3_sha256=CENSUS, code_bytes=len(image), code_sha256=digest(image),
                  whole_text=dict(start=start, end=start+len(whole), bytes=len(whole), sha256=digest(whole),
                                  fdes=len(reverse), fde_bytes=full_size, padding_bytes=len(whole)-full_size),
                  helper=witness, tls=tls_report, fields=dict(sorted(counts.items())),
                  alternate_layout_sha256=digest(alternate_text), alternate_mismatches=rejected,
                  nonunique_body_count=sum(value for value in repeats.values() if value > 1),
                  existing_wave3=len(tls_rows), new_intervals=len(records)-len(tls_rows), unresolved=[])
    body = ",\n".join(json.dumps(r, separators=(",", ":")) for r in records)
    header = json.dumps(report, indent=2)[:-2]
    manifest = (header + ',\n  "records": [\n' + body + '\n  ]\n}\n').encode()
    print(len(records), "additional FDEs,", len(image), "code bytes,", len(whole), "contiguous bytes")
    print(digest(whole), "complete text including alignment")
    return {"linked-code.bin": bytes(image), "linked-comparison.json": manifest}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rdb-dir", type=Path, required=True)
    parser.add_argument("--lz4-dir", type=Path, required=True)
    parser.add_argument("--zstd-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay changed " + name)
        print(digest(data), name)


if __name__ == "__main__":
    main()
