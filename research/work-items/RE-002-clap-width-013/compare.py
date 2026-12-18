"""Compare nine complete #115 width callers with unlinked ThinLTO objects."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest
from elf_index import sections
from fde_extents import eh_frame_records

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PROOF = HERE.parent / "RE-002-node115-help-display-width/results.json"
NAMES = ("write_args", "write_all_args", "write_arg", "write_before_after_help",
         "write_subcommands", "fill")


def relocations(elf, name):
    table = elf.get_section_by_name(".rela" + name)
    syms = elf.get_section(table["sh_link"])
    for r in table.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], kind=r["r_info_type"],
                   addend=r["r_addend"], symbol=label)


def objects(path):
    result = {}
    for crate in ("clap", "textwrap"):
        for obj in sorted(path.glob(f"*.{crate}-*.rcgu.o.rcgu.o")):
            with obj.open("rb") as stream:
                elf = ELFFile(stream)
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    name = sym.name
                    if not name.startswith(("_ZN4clap3app4help4Help", "_ZN8textwrap16Wrapper")):
                        continue
                    role = next((n for n in NAMES if f"{len(n)}{n}17h" in name), None)
                    if not role or sym["st_shndx"] == "SHN_UNDEF":
                        continue
                    sec = elf.get_section(sym["st_shndx"])
                    body = sec.data()
                    assert sym["st_info"]["type"] == "STT_FUNC" and sec["sh_flags"] & 4
                    assert name not in result and sym["st_value"] == 0 and len(body) == sym["st_size"]
                    rels = list(relocations(elf, sec.name))
                    eh = elf.get_section_by_name(".eh_frame").data()
                    refs = {r["offset"]: r["symbol"] for r in relocations(elf, ".eh_frame")}
                    pos, = [i for i, label in refs.items() if label == sec.name]
                    assert struct.unpack_from("<I", eh, pos+4)[0] == len(body) and eh[pos+8] == 4
                    lsda = elf.get_section_by_name(refs[pos+9]).data()
                    cfi = eh[pos+13:pos-4+struct.unpack_from("<I", eh, pos-8)[0]]
                    result[name] = role, body, rels, cfi, lsda
    assert len(result) == 9
    return result


def main():
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(node) == SHA
    secs = {s["name"]: s for s in sections(node)}

    def read(section, va, size):
        s = secs[section]
        i = va - s["address"]
        assert 0 <= i <= s["size"] - size
        return node[s["offset"]+i:s["offset"]+i+size]

    frames = {f["start"]: f for f in eh_frame_records(node)[1]}
    rd = secs[".rela.dyn"]
    slots = {a: v for a, k, v in struct.iter_unpack("<QQq", read(".rela.dyn", rd["address"], rd["size"]))
             if k == 8}
    assert slots[0x64e1d40] == 0x5d01bc0
    binding = json.loads(PROOF.read_bytes())["binding"]
    assert binding["node115_sha256"] == SHA
    calls = {int(x["call"], 16): int(x["owner"], 16) for x in binding["narrow_calls"]}
    starts = sorted(set(calls.values()))
    assert len(starts) == 9 and len(calls) == 19
    assert len({Path(d).resolve() for d in sys.argv[1:4]}) == 3
    good, repeat, bad = [objects(Path(d) / "release/deps") for d in sys.argv[1:4]]
    assert good == repeat
    code, rows, checked = bytearray(), [], {}
    controls = []
    for a in starts:
        f = frames[a]
        n = f["end"] - a
        t = read(".text", a, n)
        matched = []
        for name, (role, b, rels, cfi, lsda) in good.items():
            if len(b) != n:
                continue
            score = compare(b, t, rels)
            if score["relocation_qualified"]:
                matched.append((name, role, b, rels, cfi, lsda, score))
            else:
                controls.append(dict(start=a, crossed=name, diff=score["non_relocation_difference_offsets"]))
        (name, role, b, rels, cfi, lsda, score), = matched
        for old, (method, body, fixes, _, _) in bad.items():
            if method != role:
                continue
            neg = dict(start=a, width014=old, length=len(body), sha256=digest(body))
            if len(body) == n:
                trial = compare(body, t, fixes)
                assert not trial["relocation_qualified"]
                neg.update(diff=trial["non_relocation_difference_offsets"], raw=trial["raw_equal_bytes"])
            controls.append(neg)
        for wrong in (read(".text", a+1, n), bytes([t[0] ^ 1]) + t[1:]):
            assert not compare(b, wrong, rels)["relocation_qualified"]
        assert read(".gcc_except_table", f["lsda"], len(lsda)) == lsda
        size = int.from_bytes(read(".eh_frame", f["fde"], 4), "little")
        target_eh = read(".eh_frame", f["fde"], size+4)
        assert target_eh[16] == 4 and target_eh[21:].rstrip(b"\0") == cfi.rstrip(b"\0")
        for r in rels:
            i = r["offset"]
            assert r["kind"] in (2, 4, 9)
            dest = a + i + 4 + struct.unpack_from("<i", t, i)[0]
            r["target_pc_next_plus_disp"] = hex(dest)
            if dest in slots:
                r["relative"] = hex(slots[dest])
            if "unicode_width9str_width" in r["symbol"]:
                assert r["kind"] == 9 and dest == 0x64e1d40 and t[i-4:i] == b"\x31\xd2\xff\x15"
                checked[a+i-2] = a
        print(hex(a), role, n, "raw", score["raw_equal_bytes"], "fixed", score["non_relocation_bytes"],
              "fields", len(rels), "LSDA", len(lsda))
        rows.append(dict(start=a, end=f["end"], symbol=name, role=role, source_offset=len(code),
                         source_body_sha256=digest(b), target_body_sha256=digest(t), relocations=rels,
                         frame=f, lsda_bytes=len(lsda), lsda_sha256=digest(lsda),
                         object_cfi=cfi.hex(), target_cfi=target_eh[21:].hex(), **score))
        code.extend(b)
    assert checked == calls
    symbols = {".text." + row["symbol"]: row["start"] for row in rows}
    assert len(symbols) == 9
    local = 0
    for row in rows:
        for r in row["relocations"]:
            if r["symbol"] in symbols:
                assert r["kind"] == 4 and r["addend"] == -4
                assert int(r["target_pc_next_plus_disp"], 16) == symbols[r["symbol"]]
                local += 1
    print("width calls", len(checked), "internal edges", local,
          "relocations", Counter(r["kind"] for w in rows for r in w["relocations"]))
    print({k: sum(w[k] for w in rows) for k in ("bytes", "raw_equal_bytes", "non_relocation_bytes", "lsda_bytes")})
    print("verified repeat, width 0.1.14 negatives, shifts, byte flips and crossed instances")
    doc = dict(target_sha256=SHA, records=rows, controls=controls, internal_edges=local)
    for path, contents in ((HERE/"bodies.bin", code), (HERE/"records.json", (json.dumps(doc, indent=1)+"\n").encode())):
        if sys.argv[4:] == ["--write"]:
            path.write_bytes(contents)
        else:
            assert contents == path.read_bytes()


if __name__ == "__main__":
    main()
