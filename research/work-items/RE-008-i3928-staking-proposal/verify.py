#!/usr/bin/env python3
"""Compare the Proposal writer and check its four field callees without crediting them."""
import argparse
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
times = runpy.run_path(str(ROOT / "research/work-items/RE-008-i3928-staking-user-times/verify.py"))
shared = times["shared"]
SHA, FLAGS = shared["SHA"], shared["FLAGS"]
require, sha, compare = shared["require"], shared["sha"], shared["compare"]
A, B = 0x241D7D0, 0x241DA13
FIELDS = {
    "staking_validator_rmp..L1Map": (0x2D56840, 222),
    "staking_rows..Hex": (0x24A57D0, 114),
    "6quorum17h": (0x2459170, 145),
    "8category17h": (0x245B570, 247),
}
CALLS = {k + "17h": v for k, v in times["CALLS"].items()}
CALLS.update({k: v[0] for k, v in FIELDS.items()})
CALLS.update({"11collect_seq17h": 0x222BF30, "staking_hex6encode17h": shared["SLOT"]})


def table_offsets(obj, sec):
    table = obj.get_section_by_name(".rela.rodata." + sec.name[6:])
    entries = []
    for row in table.iter_relocations():
        symbol = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        require(row["r_info_type"] == 2 and row["r_offset"] == 4*len(entries)
                and obj.get_section(symbol["st_shndx"]).name == sec.name, "table reference")
        entries.append(row["r_addend"] - row["r_offset"])
    require(len(entries) == 4 and all(0 <= n < sec.data_size for n in entries), "jump offsets")
    return entries


def build(out, feature=None):
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked"]
    if feature:
        cmd.append("--features=" + feature)
    subprocess.run(cmd + ["--"] + FLAGS, cwd=HERE, check=True,
                   env={**os.environ, "CARGO_TARGET_DIR": str(out)})
    lib = out / "release/libstaking_proposal.rlib"
    sections = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if member.endswith(".o"):
            obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
            for sec in obj.iter_sections():
                if sec.name.startswith(".text."):
                    sections[sec.name[6:]] = (obj, sec)
    entry, = [v for k, v in sections.items() if k.startswith("_ZN16staking_proposal8proposal17h")]
    result = {"proposal": shared["extract"](*entry)}
    if feature:
        # Controls concern only the parent writer. Their helpers receive no comparison.
        return result
    for key in FIELDS:
        sym, = [r["symbol"] for r in result["proposal"][1] if key in r["symbol"]]
        obj, sec = sections[sym.removeprefix(".text.")]
        body, refs = shared["extract"](obj, sec)
        if key == "8category17h":
            table, = [r for r in refs if r["symbol"] == ".rodata." + sec.name[6:]]
            require(table.pop("literal") == "\0"*16, "table placeholders")
            table["jump_offsets"] = table_offsets(obj, sec)
        result[key] = (body, refs)

    def refs_of(name):
        obj, sec = sections[name.removeprefix(".text.")]
        table = obj.get_section_by_name(".symtab")
        for r in obj.get_section_by_name(".rela" + sec.name).iter_relocations():
            sym = table.get_symbol(r["r_info_sym"])
            yield sym.name or obj.get_section(sym["st_shndx"]).name

    seq, = result["staking_validator_rmp..L1Map"][1]
    visit, = {s for s in refs_of(seq["symbol"]) if "12try_for_each4call" in s}
    refs = list(refs_of(visit))
    require(any("staking_rows..Vote$GT$9serialize" in s for s in refs)
            and any("staking_hex6encode" in s for s in refs), "wrong vote sequence")
    return result


def target():
    data, delta, base, ro, evidence = times["target"]()
    end = {f["start"]: f["end"] for f in shared["eh_frame_records"](data)[1]}
    require(end[A] == B < 0x3000000, "Proposal extent")
    for a, size in FIELDS.values():
        require(end[a] == a+size, "helper extent")
    for owner, site, dest in [(0x2CE9E40, 0x2CE9F59, 0x21FBC60), (0x21FBC60, 0x21FBF64, A),
                              (0x222BF30, 0x222C210, 0x2297F40), (0x222BF30, 0x222C2E8, 0x241CFB0)]:
        require(owner <= site and site+5 <= end[owner] and dest in end and data[site-delta] == 0xe8
                and site+5+struct.unpack_from("<i", data, site-delta+1)[0] == dest, "caller")
    elf = ELFFile(io.BytesIO(data))
    slot = shared["SLOT"]
    rels = [(kind, add) for addr, kind, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if addr == slot]
    require(rels == [(8, shared["CALLS"]["to_hex_raw"])], "proposer GOT")
    evidence[slot] = "to_hex_raw via RELATIVE to 0x2eabb50"
    evidence[0x222BF30] = "collect_seq, hex via 0x2297f40 and Vote via 0x241cfb0"
    evidence.update({a: key for key, (a, _) in FIELDS.items()})
    return data, delta, base, ro, evidence


def bind(a, captured, rows, base, ro, evidence, mapping):
    for row in rows:
        off, sym = row["offset"], row["symbol"]
        dest = a+off+4+struct.unpack_from("<i", captured, off)[0]
        if row["kind"] == 2:
            i = dest-base
            if "jump_offsets" in row:
                require(i >= 0 and [dest+x-a for x in struct.unpack_from("<4i", ro, i)]
                        == row["jump_offsets"], "jump table")
            else:
                value = row["literal"].encode("ascii")
                require(i >= 0 and ro[i:i+len(value)] == value, "literal mismatch")
        else:
            role, = [k for k in CALLS if k in sym]
            require(dest == CALLS[role] and row["kind"] == (9 if dest == shared["SLOT"] else 4),
                    "wrong callee")
            row["witness"] = evidence[dest]
        require(mapping.setdefault(sym, dest) == dest and len(set(mapping.values())) == len(mapping),
                "non-bijective symbol map")
        row["destination"] = dest


def verify(compiled, negative, external):
    data, delta, base, ro, evidence = target()
    mapping, helpers = {}, []
    for name, (body, rows) in compiled.items():
        a, size = (A, B-A) if name == "proposal" else FIELDS[name]
        captured = data[a-delta:a+size-delta]
        require(len(body) == size, "length")
        stats = compare(body, captured, rows)
        require(stats["relocation_qualified"], "non-relocation difference")
        bind(a, captured, rows, base, ro, evidence, mapping)
        record = dict(name=name, start=a, end=a+size, source_body_sha256=sha(body),
                      target_body_sha256=sha(captured), relocations=rows, **stats)
        if name != "proposal":
            helpers.append(record)
            continue
        main = dict(record, source_offset=0, caller=0x21FBC60, call_site=0x21FBF64)
        require(not compare(bytes([body[0]^1])+body[1:], captured, rows)["relocation_qualified"],
                "opcode accepted")
        for row in rows:
            bad = bytearray(captured)
            bad[row["offset"]] ^= 1
            try:
                bind(a, bad, [row.copy()], base, ro, evidence, {})
            except ValueError:
                continue
            raise ValueError("destination corruption accepted")
        other, rels = external[name]
        require(len(other) == size, "external weight length")
        control = compare(other, captured, rels)
        require(control["non_relocation_difference_offsets"] == [0x1bd], "quorum load control")
        print("External VoteWeight rejected at +0x1bd (LEA instead of MOV)")
        other, renamed = negative[name]
        require(other == body, "renamed instructions changed")
        try:
            bind(a, captured, renamed, base, ro, evidence, {})
        except ValueError as exc:
            require(str(exc) == "literal mismatch", str(exc))
        else:
            raise ValueError("Title accepted")
    table, = [r for h in helpers for r in h["relocations"] if "jump_offsets" in r]
    swapped = dict(table, jump_offsets=list(reversed(table["jump_offsets"])))
    a, n = FIELDS["8category17h"]
    try:
        bind(a, data[a-delta:a+n-delta], [swapped], base, ro, evidence, {})
    except ValueError as exc:
        require(str(exc) == "jump table", str(exc))
    else:
        raise ValueError("reversed table accepted")
    print(f"Proposal {A:#x}..{B:#x}, raw {main['raw_equal_bytes']}/{B-A}, "
          f"{main['non_relocation_bytes']} non-relocation bytes equal, {len(main['relocations'])} bindings")
    print("All four uncredited helpers checked. Category offsets", table["jump_offsets"])
    print("Rejected opcode, each Proposal destination, Title and reversed jump table")
    return dict(target_sha256=SHA, rustc="1.95.0", flags=FLAGS, records=[main],
                uncredited_helpers=helpers, external_weight=control), compiled["proposal"][0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(HERE.name, SHA, flush=True)
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        out = Path(d)
        compiled = build(out / "a")
        if args.rebuild:
            require(compiled == build(out / "b"), "different clean builds")
            print("Two clean builds agree including relocation symbols and literals")
        records, blob = verify(compiled, build(out / "a", "counterexample"),
                               build(out / "a", "external-weight"))
    for name, payload in [("records.json", (json.dumps(records, indent=2)+"\n").encode()),
                          ("bodies.bin", blob)]:
        path = HERE / name
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, name + " drift")


if __name__ == "__main__":
    main()
