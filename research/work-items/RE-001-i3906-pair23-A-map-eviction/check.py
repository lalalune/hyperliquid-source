"""RE-001 #3906. Replay unlinked L1Map eviction objects against five #115 FDEs."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
from struct import pack, unpack

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PANIC, RELEASE, RESUME = 0x64df4c0, 0x64df4a0, 0x63f0a50
# ELF VAs checked against the prior history, set, and cache packets. No
# address comes from a read of the new object's matching target operand.
SITES = {
    0x2dd0070: (0x11a6080, 724, [0x26e0d30, 0x2373100, 0x247c020, 0x2dff370, RESUME, PANIC]),
    0x2dd0350: (0x11a60d4, 760, [0x26e1000, 0x2358e80, 0x2483b90, 0x246e3a0, RESUME, PANIC]),
    0x3ceb040: (0x124fbd8, 686, [0x37121e0, 0x3dc3660, 0x3935e80, 0x392ea10, RESUME, PANIC]),
    0x3ceb5a0: (0x124fc80, 724, [0x3712950, 0x3db01e0, 0x3932c30, 0x3d10dd0, RESUME, PANIC]),
    0x4dc0950: (0x12f8488, 368, [0x5250480, 0x57d76b0, 0x57d76b0, RELEASE,
                                  0x57d76b0, RELEASE, PANIC, RESUME]),
}


def check(condition, label):
    if not condition:
        raise ValueError(label)


def digest(data):
    return sha256(data).hexdigest()


def extract(build):
    objects = {}
    for group in ("history", "cache"):
        for path in sorted((build / group).glob("probe.probe.*.o")):
            with path.open("rb") as f:
                elf = ELFFile(f)
                check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
                symbols = elf.get_section_by_name(".symtab")
                for sym in symbols.iter_symbols():
                    name = sym.name
                    if not (sym["st_size"] and "L1Map$LT$" in name and
                            ("9pop_first17h" in name or "5clear17h" in name)):
                        continue
                    section = elf.get_section(sym["st_shndx"])
                    code = section.data()
                    check(section.name == ".text." + name and sym["st_info"]["type"] == "STT_FUNC"
                          and sym["st_value"] == 0 and sym["st_size"] == len(code), "source extent")
                    lsda = elf.get_section_by_name(".gcc_except_table." + name)
                    refs = []
                    for field in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                        symbol = symbols.get_symbol(field["r_info_sym"]).name
                        symbol = symbol.split(".llvm.")[0]
                        refs.append([field["r_offset"], field["r_info_type"], field["r_addend"], symbol])
                    key = str(len(code))
                    check(key not in objects, "ambiguous specialization")
                    objects[key] = dict(name=name, group=group, code=code.hex(), sha256=digest(code),
                                        relocations=refs, lsda=lsda.data().hex())
    return objects


def placed(code, fields, start, destinations):
    out = bytearray(code)
    after = 0
    for (off, kind, addend, name), dest in zip(fields, destinations, strict=True):
        check(addend == -4 and after < off <= len(code) - 4 and code[off:off + 4] == bytes(4),
              "field range or addend")
        if dest in (PANIC, RELEASE):
            check(kind == 9 and code[off-2:off] == b"\xff\x15" and
                  ("panic_in_cleanup" if dest == PANIC else "_rjem_sdallocx") in name, "GOT call")
        else:
            check(kind == 4 and code[off - 1] == 0xe8 and
                  (name == "_Unwind_Resume" if dest == RESUME else bool(name)), "direct call")
        out[off:off + 4] = pack("<i", dest + addend - (start + off))
        after = off + 4
    return bytes(out)


def verify(target, objects):
    elf = ELFFile(target)
    check(elf["e_machine"] == "EM_X86_64", "target architecture")

    def read(va, n):
        offset, = elf.address_offsets(va, n)
        target.seek(offset)
        data = target.read(n)
        check(len(data) == n, "truncated read")
        return data

    records = []
    for start, (fde, n, destinations) in SITES.items():
        header = read(fde, 21)
        size, delta, pc, extent, aug, lsda_delta = unpack("<IIiiBi", header)
        check(fde + 4 - delta == 0x103d604 and fde + 8 + pc == start and
              extent == n and aug == 4 and size >= 17, "FDE linkage")
        lsda_va = fde + 17 + lsda_delta
        obj = objects[str(n)]
        code = bytes.fromhex(obj["code"])
        lsda = bytes.fromhex(obj["lsda"])
        check(len(code) == n and digest(code) == obj["sha256"], "body hash")
        check(len(lsda) == 40 and read(lsda_va, 40) == lsda, "LSDA drift")
        refs = obj["relocations"]
        native = read(start, n)
        check(placed(code, refs, start, destinations) == native, "body or destination drift")
        # A mutated branch or data operand cannot hide behind a mask.
        for i in range(n):
            bad = bytearray(code)
            bad[i] ^= 1
            try:
                differs = placed(bad, refs, start, destinations) != native
            except ValueError:
                differs = True
            check(differs, "accepted body corruption")
        for off, _, _, _ in refs:
            wrong_target = bytearray(native)
            wrong_target[off] ^= 1
            check(placed(code, refs, start, destinations) != wrong_target, "accepted wrong target")
        raw = sum(x == y for x, y in zip(native, code, strict=True))
        compared = n - 4 * len(refs)
        record = dict(start=hex(start), end=hex(start + n), fde=hex(fde), lsda=hex(lsda_va),
                      native_sha256=digest(native), source_sha256=obj["sha256"],
                      call_targets_or_slots=[hex(t) for t in destinations],
                      bytes=n, raw_equal=raw, equal_outside_fields=compared,
                      mutations_rejected=n + len(refs))
        records.append(record)
        print(hex(start), "bytes", n, "raw", raw, "outside fields", compared,
              "LSDA", hex(lsda_va), len(lsda), "mutations", n + len(refs))
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--source", type=Path, default=Path("src/node115-base/src/l1_map.rs"))
    args = parser.parse_args()
    path = HERE / "records.json"
    if args.builds:
        check(len(args.builds) == 2, "two builds required")
        left, right = args.builds
        objects = extract(left)
        check(objects == extract(right), "object drift")
        check(all((b / "l1_map.rs").read_bytes() == args.source.read_bytes() for b in args.builds),
              "source drift")
    else:
        check(not args.write, "no regeneration without builds")
        objects = json.loads(path.read_text(encoding="utf-8"))["objects"]
    with open("artifacts/node/115/hl-node", "rb") as target:
        check(file_digest(target, "sha256").hexdigest() == SHA, "target drift")
        target.seek(0)
        print("RE-001 #3906", SHA)
        records = verify(target, objects)
    data = dict(target_sha256=SHA, source_sha256=digest(args.source.read_bytes()),
                objects=objects, comparisons=records)
    if args.write:
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    check(json.loads(path.read_text(encoding="utf-8")) == data, "packet drift")
    print("verified", len(records), "FDEs", len(args.builds), "builds")


if __name__ == "__main__":
    main()
