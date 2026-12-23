#!/usr/bin/env python3
"""MIT. Rebuild the #115 fileSnapshot Rust unwind data with separate placement witnesses."""
import argparse
from bisect import bisect_left
from hashlib import sha256
import importlib.util
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DONOR = HERE.parent / "RE-012-node115-i3921-step2-b"
REL = str(HERE.relative_to(ROOT))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
OBJECT = "ab2e4627e55435ea828094884295791f290ce5b486fc78b260fa68a9909684e5"
DRIVER = "011a51a0a4e60ab21bda20373a718e8348afcea1122741debf491a710c6e277d"
BUILD = "37dac8c76438b158bfa47628418a6d8de36257b15ee984d943b378e61787a37b"
EH, GCC, HDR = ".eh_frame", ".gcc_except_table", ".eh_frame_hdr"


def digest(data):
    return sha256(data).hexdigest()


def dump(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def compiler():
    # Import only the pinned build and symbol reader. Do not load recorded
    # comparisons, the target reader or the frame linker from that packet.
    file = DONOR / "verify.py"
    assert digest(file.read_bytes()) == DRIVER
    assert digest((DONOR / "build.sh").read_bytes()) == BUILD
    spec = importlib.util.spec_from_file_location("snapshot", file)
    donor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(donor)
    return donor


def extract(model, pc):
    """Resolve the two Rust sections from relocations in the fresh ET_REL."""
    name = model.names[pc]
    h, refs = model.sections[EH].data(), model.refs[EH]
    ref, = [r for r in refs if r["symbol"] == name]
    a = ref["offset"] - 8
    length, back, zero, size, attr = struct.unpack_from("<IIIIB", h, a)
    assert attr in (0, 4) and zero == 0 and size == len(model.code(pc))
    b = a + length + 4
    cie = a + 4 - back
    end = cie + 4 + struct.unpack_from("<I", h, cie)[0]
    assert 0 <= cie < end <= a < b <= len(h)
    cr = [r for r in refs if cie <= r["offset"] < end]
    local = [r for r in refs if a <= r["offset"] < b]
    expect = [(8, name)]
    lsda = b""
    if attr:
        tab = name.replace(".text.", ".gcc_except_table.")
        lsda = model.sections[tab].data()
        assert lsda and not model.refs[tab] and model.sections[tab]["sh_addralign"] == 4
        assert h[a+17:a+21] == bytes(4)
        expect.append((17, tab))
        assert cr == [dict(offset=cie+19, kind=2, addend=0, symbol="DW.ref.rust_eh_personality")]
    else:
        assert not cr
    assert local == [dict(offset=a+i, kind=2, addend=0, symbol=s) for i, s in expect]
    return dict(symbol=name, pc=pc, code_size=size, frame_offset=a, raw=h[a:b].hex(),
                cie_offset=cie, cie=h[cie:end].hex(), cie_refs=cr, refs=local,
                lsda=lsda.hex())


def indexed(read, addr, size, pcs):
    hdr = read(HDR, addr, size)
    assert hdr[:4] == b"\x01\x1b\x03\x3b" and len(hdr) == 12+8*struct.unpack_from("<I", hdr, 8)[0]
    idx = {}
    for i, (x, y) in enumerate(struct.iter_unpack("<ii", hdr[12:])):
        idx.setdefault(addr+y, (addr+x, addr+12+i*8))
    offsets = sorted(idx)
    rows = {}
    for pc in pcs:
        va, = [fd for fd, (fn, _) in idx.items() if fn == pc]
        i = bisect_left(offsets, va)
        assert 0 < i < len(offsets)-1
        prev, nxt = offsets[i-1], offsets[i+1]
        assert idx[prev][0] not in pcs and idx[nxt][0] not in pcs
        rows[pc] = (va, idx[va][1], (prev, idx[prev][0]), (nxt, idx[nxt][0]))
    return rows


def neighbor(read, addr, pc):
    raw = read(EH, addr, 17)
    n, back, off, size, attr = struct.unpack("<IIiIB", raw)
    assert addr+8+off == pc and attr in (0, 4)
    raw = read(EH, addr, n+4)
    tab = addr+17+struct.unpack_from("<i", raw, 17)[0] if attr else None
    return dict(va=addr, end=addr+n+4, pc=pc, size=size, cie=addr+4-back,
                table=tab, raw=raw.hex())


def left_extent(read, start):
    # For these four adjacent Rust tables the length fields use one
    # byte, and the negative action (if present) has an empty filter list.
    hdr = read(GCC, start, 5)
    assert start % 4 == 0 and hdr[0] == 255
    if hdr[1] == 255:
        assert hdr[2] == 1 and hdr[3] < 128
        n = 4 + hdr[3]
    else:
        assert hdr[1] == 0x9b and hdr[2] < 128 and hdr[3] == 1 and hdr[4] < 128
        n = 3 + hdr[2]
        action = 5 + hdr[4]
        assert n == (action+2+3) & ~3
        assert read(GCC, start+action, n+1-action) == b"\x7f" + bytes(n-action)
        n += 1
    end = (n+3) & ~3
    raw = read(GCC, start, end)
    assert raw[n:] == bytes(end-n)
    return raw


def place(src, addr, cie, lsda):
    buf = bytearray.fromhex(src["raw"])
    struct.pack_into("<Ii", buf, 4, addr+4-cie, src["pc"]-addr-8)
    if src["lsda"]:
        struct.pack_into("<i", buf, 17, lsda-addr-17)
    return bytes(buf)


def construct(src, idx, read):
    addr, hdr, prev, nxt = idx
    left = neighbor(read, *prev)
    right = neighbor(read, *nxt)
    cie = left["cie"]
    assert right["cie"] == cie and left["end"] == addr
    assert addr + len(src["raw"])//2 == right["va"]
    assert left["pc"]+left["size"] <= src["pc"]
    assert src["pc"]+src["code_size"] <= right["pc"]
    x = bytes.fromhex(src["cie"])
    y = read(EH, cie, len(x))
    meta = dict(header=hdr, row=read(HDR, hdr, 8).hex(), left=left, right=right,
                cie=cie, cie_raw=y.hex())
    tab = None
    if src["lsda"]:
        # The Rust personality reference is external to the proposed records.
        assert x[19:23] == bytes(4) and x[:19] == y[:19] and x[23:] == y[23:]
        assert left["table"] and right["table"]
        prev_table = left_extent(read, left["table"])
        tab = left["table"]+len(prev_table)
        assert tab == right["table"]-len(src["lsda"])//2 and tab % 4 == 0
        meta.update(left_table=prev_table.hex(), predicted_table=tab)
    else:
        assert x == y and left["table"] is right["table"] is None
    payload = place(src, addr, cie, tab)
    items = [(EH, addr, payload)]
    if tab is not None:
        items.append((GCC, tab, bytes.fromhex(src["lsda"])))
    return items, meta


def generate(sections, src):
    # Only these three non-code sections are available to the linker.
    accesses = []
    def read(name, va, size):
        base, block = sections[name]
        offset = va - base
        assert 0 <= offset <= len(block)-size
        accesses.append((va, va+size))
        return block[offset:offset+size]

    base, hdr = sections[HDR]
    indices = indexed(read, base, len(hdr), src)
    output, proofs = [], {}
    for pc, obj in src.items():
        data, proof = construct(obj, indices[pc], read)
        faults = [proof["left"]["va"]+4]
        if obj["lsda"]:
            faults.extend([proof["left"]["table"], proof["right"]["va"]+17])
        for fault in faults:
            def altered(name, addr, size):
                buf = bytearray(read(name, addr, size))
                if addr <= fault < addr+size:
                    buf[fault-addr] ^= 1
                return bytes(buf)
            try:
                construct(obj, indices[pc], altered)
            except AssertionError:
                continue
            raise AssertionError("accepted changed placement witness")
        proof["rejected_witness_changes"] = faults
        proofs[hex(pc)] = proof
        output.extend((pc, name, va, raw) for name, va, raw in data)

    # No indexed header row, adjacent frame, CIE or preceding exception
    # record read during placement may intersect any requested bytes.
    spans = sorted((va, va+len(raw)) for _, _, va, raw in output)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert all(hi <= a or lo >= b for lo, hi in accesses for a, b in spans)
    return output, proofs


def verify(image, src, labels):
    elf = ELFFile(BytesIO(image))
    sections = {}
    for name in (EH, GCC, HDR):
        sec = elf.get_section_by_name(name)
        sections[name] = sec["sh_addr"], sec.data()
    rows, proofs = generate(sections, src)
    assert len(rows) == 10 and sum(len(r[3]) for r in rows) == 412
    poison = {k: (a, bytearray(d)) for k, (a, d) in sections.items()}
    for _, name, va, raw in rows:
        base, buf = poison[name]
        assert 0 <= va-base <= len(buf)-len(raw)
        for i in range(len(raw)):
            buf[va-base+i] ^= 0xff
    assert generate(poison, src) == (rows, proofs)
    assert sum(len(p["rejected_witness_changes"]) for p in proofs.values()) == 14
    print("Rejected 14 adjacent witness changes")
    print("Disjoint reads, identical output with all 412 comparison bytes inverted")

    results, proposals, payload = [], [], bytearray()
    faults = shifted = 0
    for pc, name, va, raw in rows:
        base, section = sections[name]
        ref = section[va-base:va-base+len(raw)]
        assert raw == ref
        wrong = []
        for i in range(len(raw)):
            edited = bytearray(raw)
            edited[i] ^= 1
            assert edited != ref
            faults += 1
        if name == EH:
            s, proof = src[pc], proofs[hex(pc)]
            cie, tab = proof["cie"], proof.get("predicted_table")
            alts = {"CIE": place(s, va, cie+4, tab),
                    "PC": place(dict(s, pc=pc+1), va, cie, tab)}
            if tab:
                alts["LSDA"] = place(s, va, cie, tab+4)
            for role, variant in alts.items():
                assert variant != ref
                wrong.append(dict(role=role, differences=[i for i in range(len(raw))
                                                           if variant[i] != ref[i]]))
                shifted += 1
        assert raw[:-1] != ref and raw + bytes(1) != ref
        results.append(dict(pc=pc, section=name, address=va, placed_hex=raw.hex(),
                            target_hex=ref.hex(), raw_difference_offsets=[],
                            shifted=wrong, byte_flips=len(raw)))
        print(f"{pc:#x} {name} {va:#x}..{va+len(raw):#x} equal {len(raw)}/{len(raw)}")
        source = dict(path=REL+"/unwind.bin", encoding="binary", offset=len(payload),
                      length=len(raw), body_sha256=digest(raw))
        payload.extend(raw)
        role = "FDE" if name == EH else "exception table"
        proposals.append(dict(id=f"node115-info-snapshot-unwind-{va:x}",
            label=f"Info API fileSnapshot {role} for {labels[pc]} ({pc:#x})",
            target="node115", component="info-api", section=name, address=va, size=len(raw),
            source_kind="Independent Rust 1.95.0 ThinLTO with explicit frame placement",
            boundary_basis="Complete rustc FDE between adjacent indexed FDEs" if name == EH else
                           "Complete rustc exception table section bounded by adjacent LSDAs",
            target_body_sha256=digest(ref), source=source,
            evidence=REL+"/records.json", relocations=None))
    assert shifted == 16 and faults == 412
    print("Rejected", faults, "single-byte changes,", shifted, "shifted bindings and 20 lengths")
    return dict(witnesses=proofs, comparisons=results), bytes(payload), proposals


def main():
    if not __debug__:
        raise SystemExit("run with assertions enabled")
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    donor = compiler()
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(image) == donor.SHA == SHA
    rust = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    print(HERE.name, "#115", SHA)
    print(rust)
    os.environ.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1",
                      RUSTUP_AUTO_INSTALL="0", RAYON_NUM_THREADS="1")
    scratch = ROOT / "work/i3921-snapshot-unwind"
    scratch.mkdir(parents=True, exist_ok=True)
    pcs = sorted(set(donor.NAMES) - {donor.BOX})
    assert pcs == [0x29799d0, 0x297ca50, 0x297dfe0, 0x29ec020, 0x29ee240, 0x29efee0]
    inputs = donor.inputs()
    for i in range(2):
        with tempfile.TemporaryDirectory(dir=scratch) as tmp:
            os.environ["TMPDIR"] = tmp
            obj, hashes = donor.build(Path(tmp) / "fresh")
            assert digest(obj) == OBJECT
            model = donor.Model(obj)
            current = {pc: extract(model, pc) for pc in pcs}
            if i == 0:
                src, files = current, hashes
            else:
                assert current == src and files == hashes
    print("Two identical builds, including archive", files["libmybin.a"])
    evidence, data, rows = verify(image, src, donor.NAMES)
    evidence.update(node115_sha256=SHA, driver_sha256=DRIVER, rustc=rust, inputs=inputs,
                    compiled=files, object_sha256=OBJECT, source={hex(k): v for k, v in src.items()})
    for filename, payload in [
        ("records.json", dump(evidence)), ("unwind.bin", data),
        ("candidates.json", dump(dict(schema_version=1, windows=[], data_windows=rows)))]:
        dest = HERE / filename
        if args.record:
            dest.write_bytes(payload)
        assert dest.read_bytes() == payload
        print(filename, digest(payload))
    print("PASS 6 FDEs (304 bytes), 4 exception tables (108 bytes)")


if __name__ == "__main__":
    main()
