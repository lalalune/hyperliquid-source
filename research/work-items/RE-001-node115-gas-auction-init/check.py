"""Compare the #115 gas-auction constructor and verify its three slot names."""
import csv
import json
from pathlib import Path
import struct
import sys

import capstone


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


sys.path.insert(0, "tools")
import byte_progress as bp
import unwind_compare_115 as u
from vaults_registry_i3925 import load, upsert_windows

assert __debug__ and u.SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
P = Path(__file__).resolve().parent.relative_to(Path.cwd())
VA, END, SLOT = 0x3be5a00, 0x3be5b6a, 0x64e6b68
T = u.load_target()
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def instructions(a):
    raw = T.body(a, T.fdes[a]["end"] - a)
    return {ip: (n, op, arg) for ip, n, op, arg in MD.disasm_lite(raw, a)}


def rip(ip, size):
    return ip + size + struct.unpack("<i", T.body(ip + size - 4, 4))[0]


def context():
    dyn = T.secs[".rela.dyn"]
    p = T._offset(".rela.dyn", dyn["address"])
    bindings = [r for r in struct.iter_unpack("<QQq", T.data[p:p+dyn["size"]]) if r[0] == SLOT]
    assert bindings == [(SLOT, 8, VA)]
    callers = {}
    for start, site in [(0x28cd7a0, 0x28d31c8), (0x538cd30, 0x5392296), (0x5397b50, 0x539d0b6)]:
        ops = instructions(start)
        assert [ip for ip, (n, op, arg) in ops.items() if op == "call" and "[rip" in arg
                and rip(ip, n) == SLOT] == [site]
        assert ops[site+10][1:] == ("movzx", "eax, word ptr [rsp + 0x20]")
        assert ops[site+15][1:] == ("cmp", "eax, 0x1a2")
        callers[hex(start)] = [site, T.body(site, 23).hex()]
    ops = instructions(0x28cd7a0)
    assert ops[0x28d3228][1:] == ("jmp", "0x28cfb0c")
    assert ops[0x28cfb0c][1] == "lea" and rip(0x28cfb0c, 7) == 0x5ffe48
    assert ops[0x28cfb13][2] == "rcx, qword ptr [rcx + r13*8]"
    assert ops[0x28cfb17][2] == "qword ptr [r12 + rcx], rax"
    assert ops[0x28cfb53][2] == "qword ptr [r12 + rcx + 0x38], rax"
    slots = struct.unpack_from("<3Q", T.data, T._offset(".rodata", 0x5ffe48))
    assert slots == (0x3a40, 0x3a00, 0x3a80)
    writer = instructions(0x5480950)
    keys = {}
    for site, offset, key in [
        (0x548120c, 0x3a00, "register_token_gas_auction"),
        (0x5481237, 0x3a40, "perp_deploy_gas_auction"),
        (0x5481262, 0x3a80, "spot_pair_deploy_gas_auction"),
    ]:
        assert writer[site-25][1:] == ("lea", f"r8, [r15 + {offset:#x}]")
        assert writer[site-18][1] == "lea" and writer[site-18][2].startswith("rdx, [rip")
        assert writer[site-8][1:] == ("mov", f"ecx, {len(key):#x}")
        assert writer[site][1:] == ("call", "0x5673520")
        addr = rip(site-18, 7)
        pos = T._offset(".rodata", addr)
        assert T.data[pos:pos+len(key)] == key.encode()
        keys[key] = dict(offset=offset, address=addr, site=site)
    return dict(bindings=bindings, callers=callers, slots=slots, keys=keys,
                output_copy=T.body(0x28d31e2, 0x28d322d-0x28d31e2).hex(),
                store=T.body(0x28cfb0c, 0x28cfb58-0x28cfb0c).hex())


def build(root):
    assert (root/"probe.rs").read_bytes() == (P/"probe.rs").read_bytes()
    result = []
    for mode in ("borrow", "value"):
        obj = u.Object((root/(mode+".o")).read_bytes())
        (names, sec, pos, size), = obj.functions()
        assert names == ["gas_auction"] and pos == 0
        code = obj.section(sec)
        assert len(code) == size == END-VA and not obj.relocations(sec)
        frame = obj.frame(sec, pos)
        target = T.frame(VA)
        assert u.cause(frame, target) == "padding"
        assert frame["cfa"] == target["cfa"] + bytes(4)
        assert target["personality"] is None and target["lsda"] is None
        assert u.cause(frame, dict(target, range=size-1)) == "range"
        result.append((code, frame["cfa"].hex()))
    return result


def register(data, report):
    ev, src = str(P/"comparison.json"), str(P/"body.bin")
    key = "node115-gas-auction-init-3be5a00"
    assert _strict_all(w["id"] == key for w in load()["windows"] if w["target"] == "node115"
               and w["start"] < END and w["end"] > VA)
    window = dict(id=key, target="node115", start=VA, end=END, component="exchange",
                  label="Gas auction initialization with duration cap, bucket and minimum gas check",
                  boundary_basis="Full FDE and STT_FUNC, three GOT callers, named exchange auction slots",
                  source_kind="Rust 1.95.0 layout representative", evidence=ev,
                  source=dict(path=src, offset=0, length=len(data), encoding="binary", body_sha256=bp.digest(data)),
                  target_body_sha256=bp.digest(T.body(VA, END-VA)))
    upsert_windows([window], shard="research/byte-windows/fp-exchange.json",
                   evidence={src: bp.digest(data), ev: bp.digest(report)})


if __name__ == "__main__":
    assert sys.argv[3:] in ([], ["--write"], ["--register"])
    with (P.parent/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        rows = [r for r in csv.reader(f, delimiter="\t") if r[0] == hex(VA)]
    assert rows == [[hex(VA), hex(END), "362", "", "66407", ""]]
    a, b = map(Path, sys.argv[1:3])
    assert a.resolve() != b.resolve()
    results = build(a)
    assert results == build(b)
    (code, cfa), (alternate, _) = results
    assert T.fdes[VA]["end"] == END
    raw = T.body(VA, END-VA)
    matches = [ip for ip, f in T.fdes.items() if f["end"]-ip == len(code) and T.body(ip, len(code)) == code]
    assert matches == [VA] and code == raw
    control = bp.compare(alternate, raw, [])
    assert control["raw_difference_offsets"] == [91, 92, 93, 94, 97, 232, 234]
    ops = instructions(VA)
    assert sum(n for n, _, _ in ops.values()) == len(code)
    assert _strict_all(op != "call" and "rip" not in arg for _, op, arg in ops.values())
    assert _strict_all(int(arg, 16) in ops for _, op, arg in ops.values() if op.startswith("j"))
    for i in range(len(code)):
        changed = bytearray(raw)
        changed[i] ^= 1
        assert not bp.compare(code, changed, [])["raw_equal"]
    assert all(not u.same_code(code, [], m) for m in (raw[:-1], raw+b"\0"))
    frame = T.frame(VA)
    doc = dict(target_sha256=u.SHA256, start=VA, end=END, target_hex=raw.hex(),
               probe_sha256=bp.digest((P/"probe.rs").read_bytes()), context=context(),
               comparison=bp.compare(code, raw, []), exact_matches=matches, fde=frame["fde"],
               cie=frame["cie"].hex(), target_cfa=frame["cfa"].hex(), source_cfa=cfa,
               by_value_hex=alternate.hex(), by_value_control=control)
    report = (json.dumps(doc, indent=1)+"\n").encode()
    print("Linux x86-64 #115", u.SHA256)
    for path, blob in [(P/"body.bin", code), (P/"comparison.json", report)]:
        if "--write" in sys.argv:
            path.write_bytes(blob)
        assert path.read_bytes() == blob
        print(path.name, bp.digest(blob))
    print("0x3be5a00 362/362 raw, no fields, one FDE, source CFA has four extra trailing nops")
    print("Two builds, three callers, three writer keys, by-value control 355/362")
    print("362 low-bit changes, both one-byte length changes and shortened FDE rejected")
    if "--register" in sys.argv:
        register(code, report)
