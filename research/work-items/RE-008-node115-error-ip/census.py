"""RE-008 #3926. Follow the compact peer address in ValidatorIPMismatch."""
import importlib.util
import io
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT/"research/work-items"
WINDOW_PREFIX = "node115-re008-compact-peer-"
NODE, IPV4, OCTET, ESCAPE, RESERVE = 0x26a71c0, 0x25bd380, 0x25be0d0, 0x25bf330, 0x231e050
KEY, PAIRS = 0x5f3ede, 0x5f1383
ROLES = {NODE: "NodeIp$GT$9serialize", IPV4: "Ipv4Addr$GT$9serialize", OCTET: "format_u817",
         ESCAPE: "format_escaped_str_contents", RESERVE: "do_reserve_and_handle"}
LITERALS = {KEY: b"Ip", PAIRS: b"".join(b"%02d" % i for i in range(100))}


def module(path):
    spec = importlib.util.spec_from_file_location("comparison", ITEMS/path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def compare(folder, read, idx, prior):
    fields, helpers = f.extract(folder)
    funcs = f.symbols(folder)
    names = {a: helpers[a][0] for a in (NODE, ESCAPE, RESERVE)}
    rows, raw = [], bytearray()
    for a, (_, body, links, strings, frame) in fields.items():
        for p, literal in strings.items():
            f.check(read(p, len(literal)) == literal, hex(p))
        rows.append((a, body, links, frame))
    for a in (NODE, IPV4, OCTET, ESCAPE, RESERVE):
        name = names[a]
        obj, sec = funcs[name]
        body = sec.data()
        if a == NODE:
            goals = [KEY, ESCAPE, IPV4] + 5*[RESERVE]
        elif a == IPV4:
            goals = 2*[PAIRS] + 3*[OCTET] + [ESCAPE, RESERVE, RESERVE]
        else:
            old = prior[a]
            f.check(cert.sha(body) == old["raw_sha256"], name)
            goals = [int(v["destination"], 16) for v in old["relocations"]]
        links = []
        for dest, (r, label) in zip(goals, cert.relocations(obj, sec), strict=True):
            p, k = r["r_offset"], r["r_info_type"]
            f.check(r["r_addend"] == -4 and body[p:p+4] == bytes(4), label)
            if a in prior:
                old = prior[a]["relocations"][len(links)]
                f.check((p, k) == (old["offset"], old["kind"]), label)
            if dest in ROLES:
                symbol = label.removeprefix(".text.")
                f.check(k == 4 and ROLES[dest] in symbol and names.setdefault(dest, symbol) == symbol, label)
            elif dest in LITERALS:
                literal = LITERALS[dest]
                f.check(k == 2 and f.contents(obj, r)[1] == read(dest, len(literal)) == literal, label)
                print("literal", hex(dest), literal)
            else:
                f.check(a in prior and k in (2, 4, 9), label)
            links.append(dict(offset=p, type=k, addend=-4, symbol=label, width=4, endpoint=hex(dest)))
        rows.append((a, body, links, f.simple_frame(obj, sec.name.removeprefix(".text."))))
    records = []
    for a, body, links, frame in rows:
        size = len(body)
        f.check(idx[a]["end"] == a+size, hex(a))
        target, placed, mask = read(a, size), bytearray(body), set()
        for link in links:
            p, dest = link["offset"], int(link["endpoint"], 16)
            f.check(cert.destination(target, a, p) == dest, hex(a+p))
            struct.pack_into("<i", placed, p, dest-a-p-4)
            mask.update(range(p, p+4))
            print("operand", hex(a+p), hex(dest), link["symbol"])
        stats = cert.byte_progress.compare(body, target, links)
        f.check(placed == target and stats["relocation_qualified"], hex(a))
        cert.verify_frame(a, frame, read, idx[a])
        print(hex(a), size, "raw", stats["raw_equal_bytes"], "fixed", stats["equal_non_relocation_bytes"],
              "fields", len(links), cert.sha(body), cert.sha(target))
        f.check(placed != target[:-1] and placed != target+b"\xcc", "bounds")
        for i in range(size):
            bad = placed.copy()
            bad[i] ^= 1
            f.check(bad != target and (all(bad[j] == target[j] for j in range(size) if j not in mask)
                                       == (i in mask)), i)
        if a == IPV4:
            other = read(0x25bd500, size)
            f.check(idx[0x25bd500]["end"] == 0x25bd500+size and other != placed and
                    all(other[i] == body[i] for i in range(size) if i not in mask), "payload twin")
            print("wrong placement", hex(0x25bd500), cert.sha(other))
        if a == NODE:
            f.check(size == 365 and read(a+size, 1) == b"\xcc", "parent")
            records.append(dict(start=a, end=a+size, symbol=names[a], source_offset=0, fde=idx[a],
                                source_body_sha256=cert.sha(body), target_body_sha256=cert.sha(target),
                                comparison=stats, relocations=links))
            raw.extend(body)
    print("placed", len(rows), "functions and rejected", sum(len(b) for _, b, *_ in rows), "mutations")
    return records, bytes(raw), rows


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    f.check(cert.sha(data) == f.SHA, "target")
    print("RE-008 #3926 Linux x86-64 node #115", f.SHA)
    elf = ELFFile(io.BytesIO(data))
    idx = {v["start"]: v for v in cert.fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    f.check(text["sh_addr"] <= NODE < NODE+365 <= text["sh_addr"]+text["sh_size"], ".text")

    def read(a, n):
        off, = elf.address_offsets(a, n)
        return data[off:off+n]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for a, pc, dest in [(0x25fbb90, 0x25fbf66, 0x262ce10), (0x25fbb90, 0x25fbf80, 0x262c860),
                        (0x262ce10, 0x262cecc, NODE), (0x262c860, 0x262c91d, NODE),
                        (0x25f4170, 0x25f42a8, NODE), (0x25f6ee0, 0x25f7011, NODE),
                        (NODE, 0x26a7250, IPV4), (0x26a7330, 0x26a7483, 0x25bd500)]:
        ins = {i.address: i for i in md.disasm(read(a, idx[a]["end"]-a), a)}
        op = ins[pc].bytes
        f.check(op[0] == (0xe9 if pc == 0x262cecc else 0xe8) and cert.destination(op, pc, 1) == dest, hex(pc))
        print("xref", hex(a), hex(pc), op.hex(), hex(dest))
    import arms
    arms.run(folder, f, read, idx)
    prior = json.loads((ITEMS/"RE-008-staking-disabled-ip/comparison.json").read_bytes())
    f.check(prior["target"] == f.SHA, "prior digest")
    known = {int(r["start"], 16): r for r in prior["records"] if int(r["start"], 16) in ROLES}
    records, raw, rows = compare(folder/"first", read, idx, known)
    f.check((records, raw, rows) == compare(folder/"second", read, idx, known), "repeat")
    for mode in ("key", "split"):
        (obj, sec), = [v for n, v in f.symbols(folder/mode).items() if ROLES[NODE] in n]
        r, _ = next(cert.relocations(obj, sec))
        literal = f.contents(obj, r)[1]
        print(mode, len(sec.data()), literal, cert.sha(sec.data()))
        if mode == "key":
            f.check(sec.data() == raw and literal == b"Ix", mode)
        else:
            f.check(len(sec.data()) == 368 and literal == b"Ip", mode)
    census = dict(target_sha256=f.SHA, records=records)
    for name, blob in [("bodies.bin", raw), ("census.json", (json.dumps(census, indent=2, sort_keys=True)+"\n").encode())]:
        if write:
            (HERE/name).write_bytes(blob)
        f.check((HERE/name).read_bytes() == blob, name)
    print("PASS compact peer writer")


def build_delta(records, bodies_sha, census_sha):
    r, = records
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base + "/bodies.bin", base + "/census.json"
    w = dict(id=WINDOW_PREFIX+"26a71c0", target="node115", component="transport",
             label="Shared NodeIp compact JSON serializer in consensus errors and peer logs (0x26a71c0)",
             start=NODE, end=NODE+365, target_body_sha256=r["target_body_sha256"],
             source=dict(path=path, encoding="binary", offset=0, length=365, body_sha256=bodies_sha),
             source_kind="first-party clean-room Rust NodeIp Serialize derive",
             boundary_basis="Complete #115 .text FDE, peer log and consensus field calls and Rust STT_FUNC",
             evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[w], evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    cert = module("RE-008-node115-listener-certificates/compare.py")
    f = module("RE-008-node115-error-fields/census.py")
    f.cert = cert
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
