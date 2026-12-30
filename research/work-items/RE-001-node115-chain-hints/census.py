"""Static #115 Chain::size_hint comparison. Run at repository root."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-chain-hints-"

RUST = ("rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes "
        "-Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=16")
CASES = [
    (0x229b270, 0x229b520, 104, [
        (0x2379b70, 0x229ac90, 0x2379bcc, 0x2379ceb)]),
    (0x229e160, 0x229e7bc, 264, [
        (0x2346690, 0x229cf20, 0x23466c0, 0x23467f0),
        (0x2369600, 0x229bce0, 0x2369630, 0x2369760)]),
    (0x229e7c0, 0x229ecb8, 168, [
        (0x236d510, 0x229c670, 0x236d572, 0x236d723),
        (0x23792e0, 0x229d8b0, 0x2379342, 0x23794f3)]),
]

def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def rebuild(src):
    with TemporaryDirectory(dir="work") as tmp:
        (Path(tmp) / "probe.rs").write_text(src, encoding="utf-8")
        subprocess.run([*RUST.split(), "probe.rs", "--out-dir", "."], cwd=tmp, check=True)
        result = {}
        for path in sorted(Path(tmp).glob("probe.probe.*.rcgu.o")):
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                symbols = elf.get_section_by_name(".symtab")
                for s in symbols.iter_symbols():
                    if (s["st_info"]["type"] != "STT_FUNC" or not any(t in s.name for t in ("chain..Chain", "take..Take"))
                            or "9size_hint17h" not in s.name or s["st_shndx"] == "SHN_UNDEF"):
                        continue
                    eh = elf.get_section_by_name(".eh_frame").data()
                    rels = elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                    idx = s["st_shndx"]
                    sec = elf.get_section(idx)
                    require(s["st_value"] == 0 and s["st_size"] == sec.data_size, "partial symbol")
                    require(not elf.get_section_by_name(".rela" + sec.name), "text relocation")
                    rel, = [r for r in rels if symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx]
                    require(rel["r_info_type"] == 2 and rel["r_addend"] == 0, "FDE relocation")
                    f = rel["r_offset"] - 8
                    cie = f + 4 - int.from_bytes(eh[f+4:f+8], "little")
                    size = int.from_bytes(eh[f:f+4], "little") + 4
                    require(sec.data_size not in result, "ambiguous size")
                    result[sec.data_size] = (s.name, sec.data(), eh[cie:cie+24], eh[f:f+size])
        require(len(result) == 3, "three adapter size_hint symbols")
        return result


def compare():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(node) == TARGET, "wrong target")
    frames = {r["start"]: r for r in fde_extents(node)[1]}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def decode(va):
        end = frames[va]["end"]
        items = {i.address: i for i in md.disasm(node[va-4096:end-4096], va)}
        require(sum(i.size for i in items.values()) == end-va, "incomplete decode")
        return items


    source = (HERE / "probe.rs").read_text(encoding="utf-8")
    compiled = rebuild(source)
    require(compiled == rebuild(source), "build drift")
    control = rebuild(source.replace("<11>", "<10>").replace("[u64; 18]", "[u64; 17]"))
    bodies, records = b"", []
    for start, end, stride, callers in CASES:
        frame = frames[start]
        require(frame["section"] == ".text" and frame["end"] == end and frame["lsda"] is None, "extent")
        sites = []
        for caller, step, first, again in callers:
            block = decode(caller)
            calls = [i for i in block.values() if i.mnemonic == "call"]
            require([i.address for i in calls if i.op_str == hex(start)] == [first, again], "hint sites")
            steps = [i.address for i in calls if i.op_str == hex(step)]
            require(len(steps) == 2 and steps[0] < first < steps[1] < again, "iteration order")
            for before, here in zip(steps, (first, again)):
                sites.append(dict(caller=hex(caller), step=hex(step), step_site=hex(before),
                                  hint_site=hex(here), raw=block[here].bytes.hex()))
        advances = []
        if stride == 104:
            step, loads = 0x229ac90, [(0x229ad5d, 168), (0x229ada5, 288)]
            require(decode(step)[0x229acc4].op_str == "qword ptr [rsi + 0xd0], rax", "limit update")
        elif stride == 264:
            step, loads = 0x229cf20, [(0x229d00d, 56), (0x229cf9a, 96), (0x229d428, 112)]
        else:
            step, loads = 0x229c670, [(0x229c6dc, 112), (0x229ca9d, 96)]
        block = decode(step)
        for addr, width in loads:
            op = block[addr]
            require(op.mnemonic == "lea" and op.disp == width, "row advance")
            advances.append(dict(site=hex(addr), width=width, raw=op.bytes.hex()))
        ins = decode(start)
        for i in ins.values():
            require(i.mnemonic != "call" and "rip" not in i.op_str, "external operand")
            if i.mnemonic.startswith("j"):
                require(int(i.op_str, 16) in ins, "branch boundary")
        require(list(ins.values())[-1].mnemonic == "ret"
                and (list(ins.values())[1].disp == stride if stride != 104 else ins[start].disp == 2*stride), "half stride or exit")
        reachable, queue = set(), [start]
        while queue:
            va = queue.pop()
            if va in reachable:
                continue
            reachable.add(va)
            op = ins[va]
            if op.mnemonic.startswith("j"):
                queue.append(int(op.op_str, 16))
            if op.mnemonic not in ("jmp", "ret"):
                queue.append(va + op.size)
        require(len(reachable) == len(ins), "unreachable bytes")
        size = end-start
        symbol, body, cie, fde = compiled[size]
        target = node[start-4096:end-4096]
        twins = [0x5ab9560] if start == 0x229e160 else []
        require(body == target and node.count(body) == 1 + len(twins), "raw or multiplicity")
        for twin in twins:
            require(frames[twin]["end"] == twin + size and
                    node[twin-4096:twin-4096+size] == body, "uncredited twin")
        c, f = frame["cie"], frame["fde"]
        uf = node[f:f+len(fde)]
        require(cie == node[c:c+24] and fde[:4] == uf[:4] and fde[12:] == uf[12:], "CFI")
        require(all(body != c[1] for c in control.values()), "wrong width matched")
        require(body != target[:-1] and body != node[start-4095:end-4095], "controls")
        for j in range(size):
            bad = bytearray(body)
            bad[j] ^= 1
            require(bad != target, "corruption accepted")
        records.append(dict(start=start, end=end, file_offset=start-4096, frame=frame,
                            symbol=symbol, half_stride=stride, excluded_twins=twins, callers=sites, advances=advances,
                            source_offset=len(bodies), instructions=len(ins), relocations=[],
                            raw_equal=size, source_body_sha256=sha(body), target_body_sha256=sha(target),
                            cie=cie.hex(), source_fde=fde.hex(), target_fde=uf.hex(),
                            rejected=dict(short=True, shifted=True, flips=size)))
        bodies += body
    report = dict(target_sha256=TARGET, compiler=RUST, builds=2,
                  probe_sha256=sha(source.encode()), records=records,
                  control_88_and_160_byte_rows=[dict(size=k, sha256=sha(v[1])) for k,v in sorted(control.items())])
    return bodies, json.dumps(report, indent=2).encode() + b"\n"


def build_delta(records, bodies_sha, census_sha):
    code, evidence = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for r in records:
        require(r["source_body_sha256"] == r["target_body_sha256"], "mismatch")
        role = ("Take over flattened slices" if r["half_stride"] == 104 else
                "Chain over flattened hybrid maps")
        windows.append(dict(
            id=WINDOW_PREFIX + format(r["start"], "x"),
            label=f"core size_hint for {role} ({r['half_stride']} B per side)",
            component="foundation", dependency="rust-core", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=code, encoding="binary", offset=r["source_offset"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="sysroot-crate rebuild", evidence=evidence,
            boundary_basis="Complete .text FDE, internal branches, paired iterator calls and raw-equal rustc 1.95.0 STT_FUNC."))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def register():
    from register_census_delta import register as add
    add(HERE.resolve())
    path = Path("research/byte-windows.json")
    reg = json.loads(path.read_text(encoding="utf-8"))
    shard = Path("research/byte-windows/dep-rust-core-02.json")
    require(str(shard) in reg["shards"], "missing shard")
    doc = json.loads(shard.read_text(encoding="utf-8"))
    rows = reg["windows"][-len(CASES):]
    require([w["id"] for w in rows] == [WINDOW_PREFIX + format(a, "x") for a, *_ in CASES],
            "unexpected delta")
    doc["windows"].extend(rows)
    del reg["windows"][-len(CASES):]
    for file, payload in [(shard, doc), (path, reg)]:
        file.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    body, report = compare()
    for name, content in [("bodies.bin", body), ("census.json", report)]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        require(content == (HERE / name).read_bytes(), "stale " + name)
    if "--register" in sys.argv:
        register()
    print("node115", TARGET)
    for r in json.loads(report)["records"]:
        print(hex(r["start"]), "raw", r["raw_equal"], "of", r["end"] - r["start"])
