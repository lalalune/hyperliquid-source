"""Compare the compiled Exchange sequence visitor, keeping every remaining mismatch visible."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-002-node115-serde-exchange-sequence-children"
PARENTS = (0x185F330, 0x2FE66B0)
DEFAULT = 0x2B61


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def default_stores(body):
    """Verify a narrow instruction language for this straight-line default block."""
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    instructions = list(md.disasm(body[DEFAULT:DEFAULT+24], DEFAULT))
    patterns = {
        ("xorps xmm0, xmm0", "movsd qword ptr [rsp + 0x28], xmm0"):
            ("max_slippage", 0x28, 8, 0),
        ("mov eax, 0x3e8", "mov qword ptr [rsp + 0x30], rax"):
            ("max_n_depositors", 0x30, 8, 1000),
        ("mov byte ptr [rsp + 9], 2",):
            ("mode", 9, 1, 2),
    }
    ops = tuple(i.mnemonic+" "+i.op_str for i in instructions)
    found = []
    while ops:
        (pattern, result), = [(p, v) for p, v in patterns.items() if ops[:len(p)] == p]
        found.append(result)
        ops = ops[len(pattern):]
    require(len(found) == 3 and set(found) == set(patterns.values()), "wrong default")
    require(sum(i.size for i in instructions) == 24, "incomplete block")
    return [name for name, _, _, _ in found]


def compare_all(root, builds):
    sys.path.insert(0, str(root / "tools"))
    from byte_progress import compare
    from fde_extents import fde_extents
    base = root / "research/work-items"
    prior = base / PRIOR
    seed = runpy.run_path(str(prior / "rebuild.py"))
    previous = json.loads((prior / "records.json").read_text(encoding="utf-8"))
    archive = (prior / "bodies.bin").read_bytes()
    require(previous["target_sha256"] == TARGET and previous["bodies_sha256"] == digest(archive), "prior")
    rows = previous["variants"]["direct"]["records"]
    parser = runpy.run_path(str(base / "RE-001-node115-lock-name/rebuild.py"))
    image = (root / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}

    def target(va):
        return parser["read_va"](image, va, frames[va]["end"] - va)

    old, _, _ = seed["extract"](parser, builds / "duration/direct")
    code, fields, children = seed["extract"](parser, builds / "bits/direct")
    require(len(old) != 15510 and len(code) == 15510, "control and candidate lengths")
    require(len(fields) == 287 and len(rows) == len(children) == 59, "counts")
    refs = []
    for i, k, a, symbol in fields:
        require(code[i:i+4] == bytes(4) and k in (2, 4, 9, 22), "object field")
        require(a == -4 or ((i, k, a) == (11579, 2, 12) and symbol.startswith(".data.rel.ro.")), "addend")
        r = dict(offset=i, kind=k, width=4, addend=a)
        if k == 22:
            require(i == 11474 and "RandomState3new4KEYS" in symbol, "random state")
            r["relaxation"] = "gottpoff-ie-le"
        refs.append(r)

    # Require full symbols, CFI and exception data from this exact object.
    candidates = []
    for file in (builds / "bits/direct").glob("*.rcgu.o"):
        raw = file.read_bytes()
        if raw[:4] != b"\x7fELF" or b"read_exchange" not in raw:
            continue
        obj = parser["Object"](raw)
        for s in obj.syms:
            if s[1] == 2 and s[4] == len(code) and "read_exchange" in s[0] and obj.symbol_bytes(s) == code:
                candidates.append((obj, s))
    (obj, sym), = candidates
    lsda = obj.section(obj.by_name[".gcc_except_table." + sym[0]])
    source_order = default_stores(code)
    controls = []
    for i in (DEFAULT+9, DEFAULT+18):
        # Keep an invalid instruction or wrong scalar out of the effect comparison.
        bad = bytearray(code)
        bad[i] ^= 1
        try:
            default_stores(bad)
        except ValueError:
            controls.append(i)
    require(len(controls) == 2, "changed defaults")
    results = []
    for index, pc in enumerate(PARENTS):
        body = target(pc)
        metrics = compare(code, body, refs)
        require(metrics["non_relocation_difference_offsets"] == list(range(DEFAULT, DEFAULT+24)),
                "residual bytes")
        require(struct.unpack_from("<i", body, 11474)[0] == -0x450, "TLS offset")
        sites = []
        for (kind, offset, blob, links), original in zip(children, rows):
            require(original["field_type"] == kind and offset == original["native_call_offset"],
                    f"child offset {kind}")
            dest = pc + offset + 5 + struct.unpack_from("<i", body, offset+1)[0]
            require(dest == original["callees"][index]["start"] and body[offset] == 232, "call")
            child = compare(blob, target(dest), links)
            require(child["relocation_qualified"] and digest(blob) == original["source"]["sha256"]
                    and links == original["relocations"], f"child {kind}")
            sites.append(dict(index=original["index"], field=original["field"], call_offset=offset,
                              pc=hex(dest), length=len(blob), sha256=digest(blob),
                              raw=child["raw_equal_bytes"], nonfields=child["equal_non_relocation_bytes"]))
        f = frames[pc]
        cfi = parser["LIFE"]["program_frames"](image, f, obj, sym)
        native = parser["read_va"](image, f["lsda"], len(lsda))
        a, b = (bytes.fromhex(cfi[k]) for k in ("source_cie", "target_cie"))
        require(a == b[:19]+bytes(4)+b[23:] and native == lsda, "CIE or LSDA")
        results.append(dict(start=pc, end=f["end"], target_body_sha256=digest(body), comparison=metrics,
                            unwind=cfi, lsda_equal=native == lsda, target_lsda=native.hex(),
                            order=default_stores(body), children=sites))
    return code, dict(target=TARGET, body_sha256=digest(code), relocations=refs, order=source_order,
                      rejected_mutations=controls, lsda=lsda.hex(),
                      duration_control=dict(length=len(old), sha256=digest(old)), records=results)


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument("build", type=Path)
    arg.add_argument("--root", type=Path, default=HERE.parents[2])
    arg.add_argument("--write", action="store_true")
    args = arg.parse_args()
    code, row = compare_all(args.root, args.build)
    for name, data in (("bodies.bin", code), ("records.json", (json.dumps(row, indent=2)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
    print("node", TARGET)
    print("source", len(code), row["body_sha256"], row["order"], "control", row["duration_control"])
    for item in row["records"]:
        metrics = item["comparison"]
        print(hex(item["start"]), metrics["raw_equal_bytes"], "/", len(code),
              "outside fields", metrics["equal_non_relocation_bytes"], "/", metrics["non_relocation_bytes"],
              "children", len(item["children"]), "LSDA", item["lsda_equal"], item["order"])


if __name__ == "__main__":
    main()
