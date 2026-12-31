"""Static #115 comparison and source-only behavior checks for TokenDelegate."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = ROOT / "research/work-items"
model = runpy.run_path(str(PACKETS / "RE-008-staking-profile-rows/verify.py"))
abi = runpy.run_path(str(PACKETS / "RE-008-i3928-token-delegate-low-abi/verify.py"))
state, v, shared = (model[k] for k in ("state", "v", "shared"))
prior = abi["prior"]
A = 0x2c68bb0
FLAGS = [*abi["FLAGS"], "-Cllvm-args=-disable-branch-fold"]
RUST = ["rustc", "+1.95.0"]
# offset, ELF type, symbol fragment, destination, relative relocation pointee
FIELDS = [
    (0x3b, 4, "Drop$GT$4drop", 0x2c94f00, None),
    (0x12e, 9, "ledger", 0x64e7e70, 0x3c34fd0),
    (0x1cb, 9, "registration", 0x64e7e78, 0x3c3a0b0),
    (0x1f7, 9, "exempt", 0x64e7e80, 0x46f40b0),
    (0x202, 4, "6lookup", 0x243c970, None),
    (0x28c, 2, ".LCPI2_0", 0x459058, None),
    (0x292, 9, "deadline", 0x64e7e88, 0x3d66200),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fixtures():
    image = prior.load_image()
    prior.check_static(image)
    assert prior.derive(image, dict(prior.SLOTS)) == (
        Path(prior.__file__).parent / "vectors.tsv").read_text()
    cases = list(prior.SCENARIOS) + [(f"raw_{i}", dict(undelegate=i, self=0)) for i in range(256)]
    lines = []
    for name, changes in cases:
        c = dict(prior.BASE, **changes, scenario=name)
        result = prior.run(image, dict(prior.SLOTS), c, {})
        # The compiled lookup is real. Only extern contracts log events.
        events = [x for x in result["events"].split(";") if x not in ("lookup", "-")]
        stamp = struct.unpack("<iII", prior.DEADLINES[c["deadline"]])
        row = [name, c["native"], c["amount"], c["undelegate"], c["self"], c["regtime"],
               c["exempt"], c["delegate"], *stamp, result["out_tag"], ";".join(events)]
        lines.append("\t".join(map(str, row)))
    return ("\n".join(lines)+"\n").encode()


def unwind(t, o, section):
    hdr = t.sec[".eh_frame_hdr"][0]
    start, delta = struct.unpack("<ii", t.read(hdr + 12 + 8*t.starts.index(A), 8))
    fde = hdr + delta
    assert start + hdr == A and fde == 0xd86678
    native = t.read(fde, 4 + int.from_bytes(t.read(fde, 4), "little"))
    cie = fde + 4 - int.from_bytes(native[4:8], "little")
    assert cie == 0xca6ed8 and native[16] == 0
    assert struct.unpack_from("<iI", native, 8) == (A-fde-8, 720)
    eh, = [i for i, s in enumerate(o.sections) if s.name == ".eh_frame"]
    pc, = [x for x, (k, s, d) in o.relocs[eh].items() if (k, s["st_shndx"], d) == (2, section, 0)]
    data = o.bytes(eh)
    ref = pc - 4 - struct.unpack_from("<I", data, pc-4)[0]
    header = data[ref:ref+4+struct.unpack_from("<I", data, ref)[0]]
    assert header == t.read(cie, len(header))
    source = data[pc-8:pc-4+struct.unpack_from("<I", data, pc-8)[0]]
    assert source[8:12] == bytes(4) and source[12:] == native[12:] + bytes(4)
    return dict(fde=hex(fde), cie=hex(cie), cie_bytes=header.hex(), target_fde=native.hex(),
                object_fde=source.hex(), extra_cfa_nops=4, lsda=None)


def place(code, rows):
    out = bytearray(code)
    for r in rows:
        x = r["offset"]
        assert out[x:x+4] == bytes(4)
        struct.pack_into("<i", out, x, int(r["destination"], 16)+r["addend"]-A-x)
    return bytes(out)


def compare(t, obj):
    fn, = [f for f in obj.funcs if f[0] == "token_delegate"]
    _, code, rels, sec, offset = fn
    assert len(code) == t.fde[A] - A == 720 and not offset
    target = t.read(A, 720)
    ops = shared["instructions"](t, A)
    rows = []
    for (x, k, sym, d), (off, kind, label, dst, pointee) in zip(rels, FIELDS, strict=True):
        assert (x, k, d) == (off, kind, -4) and sym["st_value"] == 0
        q, = [q for q in ops.values() if v.field(q) == A+x]
        assert v.destination(q) == dst
        assert q.bytes[:-4].hex() == {4: "e8", 9: "ff15", 2: "f30f7e05"}[k]
        row = dict(offset=x, kind=k, width=4, addend=d, symbol=sym.name,
                   destination=hex(dst), instruction=q.bytes.hex())
        if k == 9:
            assert sym.name == label and sym["st_shndx"] == "SHN_UNDEF"
            assert t.rel[dst] == pointee
            row["pointee"] = hex(pointee)
        elif k == 2:
            assert sym.name == label
            assert obj.bytes(sym["st_shndx"])[:8] == t.read(dst, 8) == struct.pack("<d", 31557600.)
            row["literal"] = t.read(dst, 8).hex()
        else:
            assert label in sym.name and dst in t.fde
            helper, = [f for f in obj.funcs if f[0] == sym.name and f[3] == sym["st_shndx"]]
            row["helper"] = shared["helper"](t, dst, helper)
            assert not row["helper"]["qualified"]
        rows.append(row)
    placed = place(code, rows)
    assert placed == target
    assert place(bytes([code[0]^1])+code[1:], rows) != target
    for i, row in enumerate(rows):
        bad = rows.copy()
        bad[i] = dict(row, destination=hex(int(row["destination"], 16)+1))
        assert place(code, bad) != target
    callers = {}
    for root, at in [(0x2c060b0, 0x2c063da), (0x2385470, 0x23854b0)]:
        call = shared["instructions"](t, root)[at]
        assert call.bytes[0] == 232 and v.destination(call) == A
        callers[hex(at)] = call.bytes.hex()
    raw = sum(a == b for a, b in zip(code, target, strict=True))
    return code, dict(start=A, end=t.fde[A], source_offset=0, raw_equal=raw, nonfield=720-4*len(rows),
                      source_body_sha256=sha(code), target_body_sha256=sha(target),
                      placed_sha256=sha(placed), relocations=rows, callers=callers,
                      unwind=unwind(t, obj, sec))


def existing_callees(t):
    """Replay the six independent registry witnesses at the resolved edges."""
    edges = {p or dest for _, k, _, dest, p in FIELDS if k != 2}
    result = {}
    for shard in ("exact-copies", "dep-rust-alloc-01", "fp-staking", "fde-twins-foundation"):
        doc = json.loads((ROOT / "research/byte-windows" / (shard+".json")).read_bytes())
        for w in doc["windows"]:
            a = w["start"]
            if a not in edges:
                continue
            assert w["target"] == "node115" and t.fde[a] == w["end"] and hex(a) not in result
            n = w["end"] - a
            target = t.read(a, n)
            src = w["source"]
            data = (ROOT / src["path"]).read_bytes()
            if src["encoding"] == "hex":
                data = bytes.fromhex(data.decode())
            else:
                assert src["encoding"] == "binary"
            raw = data[src["offset"]:src["offset"]+n]
            assert sha(raw) == src["body_sha256"] and sha(target) == w["target_body_sha256"]
            mask = set()
            r = w["relocations"]
            if r:
                fields = json.loads((ROOT / r["path"]).read_bytes())
                for key in r["pointer"]:
                    fields = fields[key]
                for f in fields:
                    x = f["offset"]
                    assert f["kind"] in (2, 4, 9) and f.get("width", 4) == 4
                    assert 0 <= x <= n-4 and not mask.intersection(range(x, x+4))
                    mask.update(range(x, x+4))
            diff = {i for i, (x, y) in enumerate(zip(raw, target, strict=True)) if x != y}
            assert diff <= mask
            result[hex(a)] = dict(window=w["id"], target_sha256=sha(target), source_sha256=sha(raw),
                                  extent=n, raw_equal=n-len(diff), nonfield=n-len(mask))
    assert len(edges) == len(result) == 6
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    t = state.Target()
    compiler = subprocess.check_output(RUST + ["--version"], text=True).strip()
    assert compiler.startswith("rustc 1.95.0 ")
    source = (HERE / "delegate.rs").read_text()
    rows = fixtures()
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        p = Path(folder)
        (p / "checks.rs").write_bytes((HERE / "checks.rs").read_bytes())
        (p / "cases.tsv").write_bytes(rows)

        def build(name, flags):
            path = p / (name+".o")
            (p / "delegate.rs").write_text(source)
            subprocess.run(RUST + flags + ["--emit=obj", "delegate.rs", "-o", str(path)], cwd=p, check=True)
            return state.Obj(path)

        body, record = compare(t, build("first", FLAGS))
        assert (body, record) == compare(t, build("second", FLAGS))
        alt, = [f[1] for f in build("fold", FLAGS[:-1]).funcs if f[0] == "token_delegate"]
        assert len(alt) == 718
        controls = [("expiry < now", "expiry <= now"), ("tag == 1", "tag != 0"),
                    ("Mode::Unchecked(other as u64)", "Mode::Unchecked(0)")]
        for before, after in [("", ""), *controls]:
            assert before in source
            (p / "delegate.rs").write_text(source.replace(before, after))
            subprocess.run(RUST + ["--test", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                                   "-Aunused_variables", "delegate.rs", "-o", "checks"], check=True, cwd=p)
            result = subprocess.run([str(p / "checks")], cwd=p, capture_output=True, text=True,
                                    env=dict(os.environ, TARGET_ROWS=str(p / "cases.tsv")))
            if before:
                assert result.returncode == 101 and "checks::interpreted_target ... FAILED" in result.stdout
            else:
                assert result.returncode == 0 and "2 passed" in result.stdout, result.stdout + result.stderr

    data = dict(target_sha256=state.SHA, compiler=compiler, flags=FLAGS, records=[record],
                existing_callees=existing_callees(t), fixtures_sha256=sha(rows), rejected=controls, default_folding=dict(length=len(alt), sha256=sha(alt)))
    for name, content in [("bodies.bin", body), ("census.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())]:
        if args.write:
            (HERE / name).write_bytes(content)
        else:
            assert (HERE / name).read_bytes() == content
    print("node #115", state.SHA, compiler)
    print("0x2c68bb0 raw", record["raw_equal"], "nonfield", record["nonfield"], "placed 720/720 twice")
    print("7 fields and 2 incoming calls verified, equal CIE, object FDE has 4 extra CFA nops")
    print("276 interpreted cases, 3 source mutations rejected, opcode and 7 destination controls rejected")
    print("Six existing callee witnesses replayed, excluding nested destination closure")
    print("Default folding 718/720 extent mismatch. Lookup and error drop unqualified.")


if __name__ == "__main__":
    main()
