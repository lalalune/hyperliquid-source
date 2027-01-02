"""RE-001 #3929. Complete exchange reply FDEs in the unassigned S3 residual."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.parent / "RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
J, B, V = "compact JSON", "MessagePack borrowed", "MessagePack owned"
DISPATCH = {J: 0x4d8e0a0, B: 0x4d8fcd0, V: 0x4d8ead0}
RES, MAP, ARRAY, STR, UINT = 0x5963a10, 0x57ce100, 0x57ceba0, 0x57cf860, 0x57d00b0
STATUS, STATUSES, OID = 0x91f283, 0x459590, 0x91e438
LITERALS = {STATUS: b"status", STATUSES: b"statuses", OID: b"oid",
            0x91f27c: b"success", 0x91f277: b"error"}
ROLES = {RES: "do_reserve_and_handle", MAP: "write_map_len", ARRAY: "write_array_len",
         STR: "write_str", UINT: "write_uint", 0x57cfd20: "write_uint", 0x57cf5d0: "write_str"}
ROLES.update(dict.fromkeys([0x508eb30, 0x50686f0, 0x5077210], "serialize_entry"))
ROLES.update(dict.fromkeys([0x52b4250, 0x52b2a30, 0x52e32a0, 0x52a7b90], "collect_seq"))
# Target, Rust type, serializer, dispatch call, wrapper, tail jump, tag load(s), relocation destinations.
CASES = [
    (0x5183c20, "TwapOrder", V, 0x4d8edd6, 0x4e0b870, 0x4e0b8be,
     [0x4d8edb0, 0x4d8edbe], [0x57cfd20, 0x57cf5d0]+[RES]*12),
    (0x5184090, "TwapOrder", J, 0x4d8e29f, 0x509e1f0, 0x509e2aa,
     [0x4d8e25d], [STATUS, 0x508eb30, RES, RES]),
    (0x5184170, "TwapCancel", J, 0x4d8e60f, 0x5098c90, 0x5098d4a,
     [0x4d8e5cd], [STATUS, 0x50686f0, RES, RES]),
    (0x5184250, "TwapCancel", B, 0x4d90535, 0x4e0fb90, 0x4e0fbcc,
     [0x4d9050a], [MAP, ARRAY, STATUS, STR, 0x91f27c, STR, MAP, 0x91f277, STR, STR]),
    (0x5184380, "TwapCancel", V, 0x4d8f311, 0x4e0d6f0, 0x4e0d73e,
     [0x4d8f2e9, 0x4d8f2f7], [0x57cf5d0]+[RES]*8),
    (0x518a130, "OrderData", V, 0x4d8eba3, 0x4e0f020, 0x4e0f06e,
     [0x4d8eb89, 0x4d8eb84], [0x52b4250]+[RES]*3),
    (0x518a280, "OrderData", B, 0x4d90431, 0x4e0d3c0, 0x4e0d3fc,
     [0x4d903fc], [MAP, ARRAY, STATUSES, STR, 0x52e32a0]),
    (0x518a630, "CancelData", B, 0x4d904b3, 0x4e0d4c0, 0x4e0d4fc,
     [0x4d9047e], [MAP, ARRAY, STATUSES, STR, 0x52a7b90]),
    (0x518a7f0, "CancelData", V, 0x4d8f248, 0x4e0d8d0, 0x4e0d91e,
     [0x4d8f22e, 0x4d8f227], [0x52b2a30]+[RES]*3),
    (0x518ba40, "TrailingStop", B, 0x4d90639, 0x4e0c7c0, 0x4e0c7fc,
     [0x4d9060e], [MAP, ARRAY, OID, STR, UINT]),
    (0x518bb20, "TrailingStop", J, 0x4d8e70b, 0x5072ad0, 0x5072b8a,
     [0x4d8e6c9], [OID, 0x5077210, RES, RES]),
    (0x518bc00, "TrailingStop", V, 0x4d8f49a, 0x4e0f460, 0x4e0f4ae,
     [0x4d8f471, 0x4d8f47f], [0x57cfd20]+[RES]*3),
]
ELEMENTS = {
    0x52b4250: (0x52b4317, 0x5189320, 0x51895cf, b"totalSz"),
    0x52e32a0: (0x52e3367, 0x5188f20, 0x5189168, b"totalSz"),
    0x52b2a30: (0x52b2af8, 0x518a440, None, b""),
    0x52a7b90: (0x52a7e5b, 0x518a440, None, b""),
    0x508eb30: (0x508ebea, 0x51833f0, 0x5183443, b"running"),
    0x50686f0: (0x50687aa, 0x51837d0, 0x51837fb, b"success"),
}


def functions(out):
    for path in out.glob("replies.replies.*.rcgu.o"):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                yield sym.name, (obj, sym)


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}
    links = {a: t for a, k, t in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}

    def read(a, n):
        pos, = elf.address_offsets(a, n)
        return image[pos:pos+n]

    def op(owner, site):
        ops = prior.insns(read(owner, fdes[owner]["end"]-owner), owner)
        item, = [i for i in ops if i.address == site]
        return item

    def edge(owner, site, mnemonic, dest):
        i = op(owner, site)
        if not (i.mnemonic == mnemonic and prior.target(i) == dest):
            raise AssertionError()
        return [site, i.bytes.hex(), dest]

    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(f, delimiter="\t")
                  if not r["same_neighbour_attribution_inference"]}
    subprocess.run(["bash", HERE / "build.sh", out], check=True)
    builds = {limit: dict(functions(out / str(limit))) for limit in (50, 100)}
    rows, blob, rejected = [], b"", 0
    for a, typ, codec, call, wrapper, jump, tag_sites, destinations in CASES:
        fde = fdes[a]
        if not (fde["section"] == ".text" and not fde["lsda"] and ledger[a] == fde["end"]):
            raise AssertionError()
        n = fde["end"]-a
        native = read(a, n)
        parent = DISPATCH[codec]
        edges = [edge(parent, call, "call", wrapper), edge(wrapper, jump, "jmp", a)]
        tag = typ.removesuffix("Data")
        tag = (tag[0].lower()+tag[1:]).encode()
        tag_ops = [op(parent, site) for site in tag_sites]
        if codec == V:
            if not (all(i.mnemonic.startswith("mov") for i in tag_ops)):
                raise AssertionError()
            if not (b"".join(bytes(i.bytes[-i.imm_size:]) for i in tag_ops) == tag):
                raise AssertionError()
        else:
            addr = prior.target(tag_ops[0])
            if codec == J:
                addr = links[addr+16]
            if not (read(addr, len(tag)) == tag):
                raise AssertionError()
        limit = 50 if codec == B else 100
        defs = builds[limit]
        needle = "replies.."+typ+"$GT$9serialize"
        (name, (obj, sym)), = [(k, v) for k, v in defs.items() if needle in k and v[1]["st_size"] == n]
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        if not (sym["st_value"] == 0 and len(raw) == n):
            raise AssertionError()
        if not (obj.get_section_by_name(".gcc_except_table."+name) is None):
            raise AssertionError()
        rel = obj.get_section_by_name(".rela"+sec.name)
        syms = obj.get_section(rel["sh_link"])
        fields = []
        for r, dest in zip(rel.iter_relocations(), destinations, strict=True):
            ref = syms.get_symbol(r["r_info_sym"])
            k, off = r["r_info_type"], r["r_offset"]
            if not (r["r_addend"] == -4 and raw[off:off+4] == bytes(4)):
                raise AssertionError()
            field = dict(offset=off, width=4, kind=k, addend=-4, destination=dest, symbol=ref.name)
            if dest in LITERALS:
                literal = LITERALS[dest]
                data = obj.get_section(ref["st_shndx"])
                pos = ref["st_value"]
                if not (k == 2 and data.data()[pos:pos+len(literal)] == literal == read(dest, len(literal))):
                    raise AssertionError()
                field.update(section=data.name, literal=literal.decode())
            else:
                if not (k == 4 and ROLES[dest] in ref.name and dest in fdes):
                    raise AssertionError()
                field.update(role=ROLES[dest], target_length=fdes[dest]["end"]-dest)
                if dest in ELEMENTS:
                    site, element, loc, text = ELEMENTS[dest]
                    edges.append(edge(dest, site, "jmp" if codec == J else "call", element))
                    if loc:
                        ptr = prior.target(op(element, loc))
                        if not (read(ptr, len(text)) == text):
                            raise AssertionError()
                        edges.append(edge(element, loc, "lea", ptr))
            fields.append(field)
        metrics = check(a, raw, fields, b"", native, b"")
        print(hex(a), typ, codec, n, metrics["raw_equal_bytes"], "raw", metrics["equal_non_relocation_bytes"], "outside relocations")
        for i in range(n+1):
            bad = bytearray(native)
            if i == n:
                bad.pop()
            else:
                bad[i] ^= 1
            try:
                check(a, raw, fields, b"", bad, b"")
            except AssertionError as e:
                if not (str(e) in ("instruction", "destination", "extent")):
                    raise AssertionError()
                rejected += 1
            else:
                raise AssertionError("accepted corruption")
        rows.append(dict(start=a, end=a+n, fde=fde["fde"], source_offset=len(blob), symbol=name,
                         target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics,
                         relocations=fields, edges=edges, dispatcher=parent, tag=tag.decode(), codec=codec,
                         tag_loads=[[i.address, i.bytes.hex()] for i in tag_ops], import_limit=limit,
                         differences=[i for i in range(n) if raw[i] != native[i]]))
        blob += raw
    for x, y in [(1, 2), (5, 8), (6, 7)]:
        for left, right in [(rows[x], rows[y]), (rows[y], rows[x])]:
            a, b = left["start"], left["source_offset"]
            size = left["end"]-a
            c = right["source_offset"]
            if not (left["symbol"] != right["symbol"] and blob[b:b+size] == blob[c:c+size]):
                raise AssertionError()
            try:
                check(a, blob[b:b+size], right["relocations"], b"", read(a, size), b"")
            except AssertionError as e:
                if not (str(e) == "destination"):
                    raise AssertionError()
            else:
                raise AssertionError("accepted exchanged calls")
    print(len(rows), "FDEs", len(blob), "bytes", rejected, "mutations and six exchanged bindings rejected")
    return blob, dict(target_sha256=prior.SHA, records=rows)
def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    windows = []
    for i, row in enumerate(doc["records"]):
        a, end = row["start"], row["end"]
        w = dict(id=f"node115-exchange-reply-{a:x}", component="exchange", target="node115",
                 start=a, end=end, target_body_sha256=row["target_body_sha256"],
                 label=f"{row['tag']} exchange reply data {row['codec']} Serialize ({a:#x})",
                 evidence=str(DOC), source_kind="rustc 1.95.0 ThinLTO exchange serializer probe",
                 source=dict(path=str(BIN), encoding="binary", length=end-a, offset=row["source_offset"],
                             body_sha256=row["source_body_sha256"]),
                 boundary_basis="Complete #115 FDE, dispatcher tag and wrapper tail jump, equal-size compiler symbol",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if not (hits == [w] or (mode == "--register" and not hits)):
            raise AssertionError()
        windows.append(w)
    if mode == "--register":
        upsert_windows(windows, shard="research/byte-windows/fp-exchange.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
