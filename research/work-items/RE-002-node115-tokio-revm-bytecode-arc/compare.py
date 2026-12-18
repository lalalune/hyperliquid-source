"""Static Arc drop_slow comparison for Linux x86-64 node #115."""
import argparse
import json
from pathlib import Path
import struct

from build import HERE, SOURCES, vt


if not __debug__:
    raise RuntimeError("Run without -O")

START = 0x5bde820
UID = "node115-tokio-revm-bytecode-arc-5bde820"
ONCE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/sync/once/futex.rs"
MESSAGE = b"internal error: entered unreachable code: invalid Once state"


def field(text, start, offset):
    return start + offset + 4 + struct.unpack_from("<i", text, offset)[0]


def read_object(root):
    [(caller, owner)] = vt.objects([root/"owner.o"],
        lambda name: "owner" if "drop_in_place$LT$revm_bytecode..bytecode..Bytecode$GT$" in name else None)
    [(method, body)] = vt.objects([root/"arc.o"],
        lambda name: "arc" if "9drop_slow" in name else None)
    r, = caller["relocations"]
    assert len(owner) == 16 and owner[9:11] == bytes.fromhex("ff25")
    assert r["symbol"] == method["symbol"] and r["offset"] == 11 and r["kind"] == 9 and r["addend"] == -4
    return caller, method, body


def link_edge(elf, caller, method):
    owner, = [u for u, names in elf.names.items() if caller["symbol"] in names]
    addr, = [u for u, names in elf.names.items() if method["symbol"] in names]
    slot = field(elf.body(owner), owner, 11)
    assert elf.rel[slot] == addr
    return dict(owner=owner, slot=slot, entry=addr)


def location(elf, p):
    size, line, column = struct.unpack("<QII", elf.read(elf.dr, p+8, 16))
    return elf.read(elf.ro, elf.rel[p], size), line, column


def observations(elf, addr):
    b = elf.body(addr)
    def dest(p):
        return field(b, addr, p)
    assert dest(0x3b) == dest(0x6c) == dest(0xaa) == dest(0x102)
    assert dest(0x8b) == dest(0xda)
    assert dest(0x79) == dest(0xc8) and dest(0x80) == dest(0xcf)
    path, line, col = location(elf, dest(0x80))
    assert (path, line, col) == (ONCE, 91, 18)
    assert elf.read(elf.ro, dest(0x79), len(MESSAGE)) == MESSAGE
    return dict(record=dest(0x80), message=dest(0x79), file=path.decode(), line=line, column=col,
                panic_slot=dest(0x8b), allocator_slot=dest(0x3b))


def consumers(target):
    # These are full decoded call-site groups with an independent panic location.
    rows = []
    cases = (
        (0x3c28a90, 0x2ab, 342, 25, (0x16e, 0x2a0, 0x2d5)),
        (0x434d2c0, 0x5f8, 342, 25, (0x219, 0x2e6, 0x5ca, 0x61b, 0x63e, 0x65c)),
        (0x4335cf0, 0x79e, 276, 54, (0x347, 0x4e1, 0x57b, 0x777, 0x831, 0x84f)),
        (0x4336560, 0x79e, 276, 54, (0x347, 0x4e1, 0x57b, 0x777, 0x831, 0x84f)),
        (0x546c330, 0x79e, 276, 54, (0x347, 0x4e1, 0x57b, 0x777, 0x831, 0x84f)),
    )
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    slot = 0x64e4fa8
    assert target.rel[slot] == START
    for start, site, line, col, offsets in cases:
        text = target.body(start)
        ops = {op.address-start: op for op in md.disasm(text, start)}
        lea = ops[site]
        assert lea.mnemonic == "lea" and lea.operands[1].mem.base == capstone.x86.X86_REG_RIP
        record = lea.address+lea.size+lea.operands[1].mem.disp
        path, l, c = location(target, record)
        assert path.endswith(b"z_vendor/revm-bytecode/src/bytecode/mod.rs") and (l, c) == (line, col)
        calls = [i for i, op in ops.items() if op.mnemonic == "call" and op.operands[0].type == capstone.CS_OP_MEM
                 and op.operands[0].mem.base == capstone.x86.X86_REG_RIP
                 and op.address+op.size+op.operands[0].mem.disp == slot]
        assert calls == list(offsets)
        rows.append(dict(start=start, end=target.frames[start], location_offset=site, record=record,
                         line=line, column=col, calls=calls, target_body_sha256=vt.digest(text)))
    return dict(slot=slot, path="z_vendor/revm-bytecode/src/bytecode/mod.rs", callers=rows)


def inspect(args):
    target = vt.Image(Path("artifacts/node/115/hl-node"), vt.TARGET)
    native = target.body(START)
    assert len(native) == 273 and native[0x22:0x25] == bytes.fromhex("ff5020")
    incoming = consumers(target)
    print("27 references to the same slot from five callers with REVM Bytecode locations")
    tags = observations(target, START)
    print("Repeated Once location", tags["line"], tags["column"], "and four uses of one deallocation slot")
    controls, local = {}, {}
    for name, root in (("wave3", args.control_dir), ("wave2", args.target_dir)):
        trials, info = {}, {}
        for level in ("level3", "level2"):
            owner, method, code = read_object(root/level)
            info[level] = dict(owner=owner, arc=method)
            measurements = dict(size=len(code), source_body_sha256=vt.digest(code))
            if name == "wave2" and level == "level3":
                assert len(code) == 256
                print(name, level, len(code), "extent mismatch")
            else:
                assert len(code) == len(native)
                fields = vt.bare(method["relocations"])
                assert len(fields) == 12
                check = vt.compare(code, native, fields)
                measurements.update(relocations=fields, comparison=check)
                print(name, level, check["raw_equal_bytes"], "of", len(code), "compiler",
                      check["equal_non_relocation_bytes"], "of", check["non_relocation_bytes"], "literals")
                if name == "wave3":
                    assert check["non_relocation_difference_offsets"] == [20, 21, 24, 25, 27, 28, 29]
                    assert code[0x12:0x16] == bytes.fromhex("488b7b48")
                    assert not check["relocation_qualified"]
                else:
                    assert check["relocation_qualified"] and not check["raw_equal"]
                    assert check["raw_equal_bytes"] == 235
                    assert code[0x1a:0x1e] == bytes.fromhex("488d7b48")
                    assert code[0x22:0x25] == native[0x22:0x25]
                    vt.negative_controls(code, native, fields)
                    primary = code
                    candidate = dict(id=UID, start=START, end=target.frames[START], source_offset=0,
                                     target_body_sha256=vt.digest(native), **measurements)
            trials[level] = measurements
        exe = vt.Image(root/"arc_probe")
        edge = link_edge(exe, owner, method)
        body = exe.body(edge["entry"])
        linked = vt.compare(body, native, fields)
        assert not linked["raw_equal"]
        assert linked["non_relocation_difference_offsets"] == check["non_relocation_difference_offsets"]
        covered = {i for f in fields for i in range(f["offset"], f["offset"]+4)}
        assert all(body[i] == code[i] for i in range(len(body)) if i not in covered)
        print(name, "independent link", linked["raw_equal_bytes"], "of", len(native))
        controls[name] = trials
        local[name] = dict(libraries=json.loads((root/"inputs.json").read_bytes()), executable_sha256=exe.sha,
                           objects=info, linked_edge=edge, linked_sha256=vt.digest(body),
                           observations=observations(exe, edge["entry"]), comparison=linked)
    prior, = vt.objects([args.prior], lambda n: "arc" if "9drop_slow" in n else None)
    old, old_code = prior
    baseline = controls["wave3"]["level2"]
    assert vt.digest(old_code) == baseline["source_body_sha256"]
    assert vt.bare(old["relocations"]) == baseline["relocations"]
    local["prior"] = old
    print("Earlier Wave 3 object reproduces the seven differing literals")
    print("Rejected 225 literal mutations and 12 field omissions. No exact or caller credit")
    proof = dict(records=[candidate], target_sha256=target.sha, archives=SOURCES,
                 controls=controls, native=tags, incoming=incoming)
    return {"body.bin":primary, "records.json":proof, "local.json":local}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prior", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    parser.add_argument("--control-dir", type=Path, required=True)
    parser.add_argument("--strict-local", action="store_true")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, value in inspect(args).items():
        if not isinstance(value, bytes):
            value = (json.dumps(value, sort_keys=True, separators=(",", ":"))+"\n").encode()
        if args.output_dir:
            args.output_dir.mkdir(parents=True, exist_ok=True)
            (args.output_dir/name).write_bytes(value)
        elif name == "local.json":
            original = vt.get(HERE/name, "ecb0888d91da27f73901ee356138652100c533cebb8fe4158512d40a5064281d")
            if args.strict_local:
                assert original == value
        else:
            assert (HERE/name).read_bytes() == value
        print(name, vt.digest(value))


if __name__ == "__main__":
    main()
