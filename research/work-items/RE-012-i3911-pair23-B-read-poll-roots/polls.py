"""Rebuild three frame poll variants or replay their retained unlinked code."""
from difflib import SequenceMatcher
from hashlib import sha256
import json
import mmap
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile
from verify import HERE, RPC, LISTENER, SHA, cs, lsda, check

VARIANTS = ("base", "ht", "hti")


def digest(blob):
    return sha256(blob).hexdigest()


def extract(obj):
    oracle = json.loads((HERE / "drops.json").read_text())["comparisons"]
    checks, helpers, poll = {}, {}, None
    with obj.open("rb") as f:
        elf = ELFFile(f)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            name = sym.name
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            if not re.search(r"10read_bytes28|10read_exact28|11read_header28|Timeout.*4poll|deadline\.\.(measure|transfer)", name):
                continue
            sec = elf.get_section(sym["st_shndx"])
            body = sec.data()
            check(len(body) == sym["st_size"] and sym["st_value"] == 0, "not a complete function")
            rel = elf.get_section_by_name(".rela" + sec.name)
            relocs = []
            for r in rel.iter_relocations() if rel else []:
                target = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
                label = target.name or elf.get_section(target["st_shndx"]).name
                relocs.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
            if "deadline.." in name:
                for address, row in oracle.items():
                    if digest(body) != row["raw_sha256"]:
                        continue
                    check([(o, k, a) for o, k, a, _ in relocs] ==
                          [(v["offset"], v["kind"], v["addend"]) for v in row["fields"]], "drop RELA")
                    table = elf.get_section_by_name(".gcc_except_table." + name).data()
                    check(lsda.decode_lsda(table, 0, 0)["call_site_table_bytes_hex"] ==
                          row["lsda_site_bytes"], "fresh drop LSDA call-site table")
                    checks[address] = digest(body)
                continue
            if "10read_bytes28" not in name:
                helpers[name.split("17h")[0]] = [len(body), digest(body)]
                continue
            check(poll is None, "ambiguous frame poll")
            # Retain the code and the measured call fields. No placement in either reader.
            edges = []
            for off, kind, addend, label in relocs:
                role = next((s for s in ("10read_exact28", "11read_header28", "4poll17h", "Compression6record")
                             if s in label), None)
                if role and (body[off - 1:off] == b"\xe8" or body[off - 2:off] == b"\xff\x15"):
                    edges.append([off, kind, addend, role])
            poll = dict(raw=body.hex(), sha256=digest(body), selected_calls=edges)
    check(poll is not None and checks.keys() == oracle.keys(), "missing reader or drops")
    return dict(poll=poll, drops=checks, helpers=helpers)


def shape(data, base):
    code = list(cs.disasm_lite(data, base))
    check(sum(step[1] for step in code) == len(data), "instruction gap")
    result = []
    for _, _, op, arg in code:
        if (op.startswith("j") or op == "call") and arg.startswith("0x"):
            arg = "internal" if op != "call" and base <= int(arg, 16) < base + len(data) else "external"
        arg = re.sub(r"\[rip [+-] 0x[0-9a-f]+\]", "[rip]", arg)
        result.append((op, arg))
    return result


def compare(raw):
    with open("artifacts/node/115/hl-node", "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        check(digest(m) == SHA, "target digest")
        records = json.loads((HERE / "observed.json").read_text())["bodies"]
        for name in VARIANTS:
            row = raw[name]
            oracle = json.loads((HERE / "drops.json").read_text())["comparisons"]
            check(row["drops"] == {addr: v["raw_sha256"] for addr, v in oracle.items()}, "drop identities")
            code = bytes.fromhex(row["poll"]["raw"])
            for offset, kind, addend, role in row["poll"]["selected_calls"]:
                opcode = b"\xe8" if kind == 4 else b"\xff\x15"
                check(kind in (4, 9) and addend == -4 and code[offset:offset + 4] == bytes(4)
                      and code[offset - len(opcode):offset] == opcode, "retained call field")
            check(digest(code) == row["poll"]["sha256"], "probe code hash")
            rebuilt = shape(code, 0)
            row["length"], row["instructions"] = len(code), len(rebuilt)
            row["comparisons"] = {}
            for a in (RPC, LISTENER):
                rec = records[hex(a)]
                body = m[a - 4096:a - 4096 + rec["length"]]
                check(digest(body) == rec["sha256"], "FDE identity")
                native = shape(body, a)
                match = SequenceMatcher(None, native, rebuilt, autojunk=False)
                equal = sum(item.size for item in match.get_matching_blocks())
                row["comparisons"][hex(a)] = dict(extent_delta=len(code)-len(body), raw_equal=code == body,
                                                   native_instructions=len(native), sequence_equal=equal)
            print(name, row["length"], row["instructions"], row["comparisons"], "drop hashes", len(row["drops"]))


if __name__ == "__main__":
    path = HERE / "polls.json"
    if len(sys.argv) == 1:
        raw = json.loads(path.read_text())
    else:
        raw = {name: extract(Path(sys.argv[1]) / (name + ".o")) for name in VARIANTS}
    compare(raw)
    content = json.dumps(raw, indent=2, sort_keys=True) + "\n"
    if sys.argv[2:] == ["--record"]:
        path.write_text(content)
    check(path.read_text() == content, "poll observations differ")
