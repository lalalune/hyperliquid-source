"""RE-011 #3918. Compare the Eip7702 authorization list item writers. MIT."""
import argparse
import json
from pathlib import Path
import runpy

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
wire = runpy.run_path("research/work-items/RE-011-evm-wire-json-5b61290/census.py")
elf, old, outer, sha, rel = (wire[k] for k in ("elf", "old", "outer", "sha", "rel"))
WINDOW_PREFIX = "node115-evm-auth-item-"
TX, PRETTY = 0x5b64ad0, 0x5b647e0
SYMBOL = "SignedAuthorizationWire$GT$9serialize"
wire["CASES"].update({
    TX: ("compact-2", "Compact SignedAuthorizationWire", 375, SYMBOL),
    PRETTY: ("pretty-2", "Pretty SignedAuthorizationWire", 752, SYMBOL),
})
wire["CALLS"].update({0x50768e0: "15serialize_entry", 0x5091bf0: "15serialize_entry",
                      0x4fb31d0: "U256", 0x4e2dcf0: "H160"})
KEYS = {0x93e377: b"chainId", 0x93e2b3: b"address", 0x93e37e: b"nonce",
        0x93e36e: b"yParity", 0x93e375: b"r", 0x93e376: b"s"}
outer["DATA"].update(KEYS)
PATHS = {
    TX: [(0x5b61290, 0x5b61609), (0x5b66860, 0x5b66874),
         (0x507a230, 0x507a30c, 0x507a356)],
    PRETTY: [(0x5b62270, 0x5b62994), (0x5b674f0, 0x5b67504), (0x5081530, 0x50816cf)],
}


def reach(t, md, objects, a):
    steps = PATHS[a]
    obj, fn = wire["select"](objects, steps[0][0])
    path = []
    for (start, *sites), dest in zip(steps, [steps[1][0], steps[2][0], a], strict=True):
        name, body, fields, _, _ = fn
        native = t.read(start, t.fde[start]-start)
        changes, _ = wire["shared"]["compare"](body, native, fields)
        calls = [i for i in md.disasm(native, start) if i.mnemonic in ("call", "jmp")
                 and i.imm_size == 4 and i.operands[0].imm == dest]
        assert [i.address for i in calls] == sites
        edges = []
        for ins in calls:
            x = ins.address-start+1
            (_, k, s, add), = [r for r in fields if r[0] == x]
            assert ins.size == 5 and k == 4 and add == -4
            owner, (j, off, _) = old["resolve"](objects, obj, s)
            target, = [f for f in owner.funcs if f[3:] == (j, off)]
            edges.append(dict(pc=ins.address, raw=ins.bytes.hex(), symbol=target[0]))
        assert len({e["symbol"] for e in edges}) == 1
        path.append(dict(start=start, size=len(body), symbol=name, target=dest,
                         source_sha=sha(body), target_sha=sha(native), edges=edges,
                         raw_unequal=changes, fields=[dict(offset=x, kind=k, to=rel(t, start+x))
                                                    for x, k, _, _ in fields]))
        obj, fn = owner, target
    assert (obj, fn) == wire["select"](objects, a)
    return path


def decimal_controls(t, md):
    evidence = []
    for a, pcs in [
        (0x50768e0, (0x507696a, 0x5076993, 0x50769c7, 0x50769aa)),
        (0x5091bf0, (0x5091c17, 0x5091c4c, 0x5091c80, 0x5091c63)),
        (0x507a230, (0x507a31e, 0x507a35b)),
    ]:
        instructions = {i.address: i for i in md.disasm(t.read(a, t.fde[a]-a), a)}
        for pc in pcs:
            i = instructions[pc]
            if a == 0x507a230:
                assert i.mnemonic == "sub" and i.operands[1].imm == -128
            elif pc == pcs[0]:
                assert i.mnemonic == "movzx" and i.op_str == "ebp, byte ptr [rbx]"
            elif pc == pcs[3]:
                assert i.mnemonic == "lea" and i.address+i.size+i.disp == 0x91b2fc
            else:
                assert i.mnemonic == "cmp" and i.operands[1].imm == (99 if pc == pcs[1] else 10)
            evidence.append(dict(pc=pc, raw=i.bytes.hex(), instruction=i.mnemonic+" "+i.op_str))
    digits = t.read(0x91b2fc, 200)
    assert digits == "".join(f"{n:02d}" for n in range(100)).encode()
    return dict(instructions=evidence, digit_pairs=digits.decode())


def build_delta(records, bodies_sha, census_sha):
    root = HERE.relative_to(ROOT).as_posix()
    src, ev = root + "/bodies.bin", root + "/census.json"
    windows = []
    for i, r in enumerate(records):
        a = r["start"]
        w = dict(id=WINDOW_PREFIX + f"{a:x}", component="evm", target="node115",
                 label=f"{r['name']} JSON ({a:#x})",
                 start=a, end=r["end"], target_body_sha256=r["target_sha"],
                 source=dict(path=src, encoding="binary", offset=r["source_offset"],
                             length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 ThinLTO wire reconstruction", evidence=ev,
                 boundary_basis="Complete #115 FDE, CFI, archive writer edges and equal STT_FUNC",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        windows.append(w)
    return dict(windows=windows, evidence_sha256={src: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("folder", type=Path)
    parser.add_argument("suffix")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = elf.Target()
    print("node115", elf.SHA)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    rows, bodies = [], bytearray()
    for a, fmt in [(TX, "compact"), (PRETTY, "pretty")]:
        objects = outer["load"](args.folder / f"{fmt}-2-{args.suffix}")
        path = reach(t, md, objects, a)
        body, row = wire["inspect"](t, md, objects, a, len(bodies))
        assert [d["address"] for d in row["data"] if d["address"] in KEYS] == list(KEYS)
        wrong = outer["load"](args.folder / f"{fmt}-bad")
        assert wire["select"](wrong, a)[1][1] == body
        try:
            wire["inspect"](t, md, wrong, a, len(bodies))
        except ValueError as exc:
            assert str(exc).endswith("b'yParitX'")
            print("reject unchanged code", exc)
        else:
            raise AssertionError("accepted renamed key")
        row["callers"] = path
        bodies.extend(body)
        rows.append(row)
    report = (json.dumps(dict(target_sha256=elf.SHA, decimal=decimal_controls(t, md), records=rows), indent=2, sort_keys=True)+"\n").encode()
    for file, content in [("bodies.bin", bodies), ("census.json", report)]:
        if args.write:
            (HERE / file).write_bytes(content)
        assert (HERE / file).read_bytes() == content
        print(file, sha(content))
    print("PASS short, long, shifted extent, all field omissions and all unmasked byte flips")
