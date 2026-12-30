"""Four partial node 115 windows equal to bodies of the RE-011 evm-rpc server-macro build (MIT).

  python3 census.py                     verify census.json and bodies.bin against the target
  python3 census.py --generate DIR      read bodies from DIR/target/release/deps/*.rcgu.o after
                                        research/work-items/RE-011-i3922-evm-rpc-server-macro/build.sh DIR
Also the adapter for tools/register_census_delta.py.
"""
import argparse, glob, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_PREFIX = "node115-rpcb-"
TARGET = ROOT / "artifacts/node/115/hl-node"
REHASH = ("_RNCINvMs6_NtCsgvbsrvnw3yD_9hashbrown3rawINtB8_8RawTableTNtNtNtCs9lXXVBuyirf_16alloy_primitives4bits7address7Address"
          "NtNtCs7wr3IkeM6Ow_19alloy_rpc_types_eth5state15AccountOverrideEE14reserve_rehashNCINvNtBa_3map11make_hasher")
DROP = ("_RNvXsg_NtCsgvbsrvnw3yD_9hashbrown3rawINtB5_8RawTableTNtNtNtCs9lXXVBuyirf_16alloy_primitives4bits7address7Address"
        "NtNtCs7wr3IkeM6Ow_19alloy_rpc_types_eth5state15AccountOverrideEENtNtNtCsgEmfK2I1SDS_4core3ops4drop4Drop4drop")
DEBUG = "_RNvXs1g_NtCsgEmfK2I1SDS_4core3fmtRNtNtCs9mngiTmydfs_15jsonrpsee_types5error11ErrorObjectNtB6_5Debug3fmt"
ACCOUNT_OVERRIDE_DROP = 0x29ef890
PLAN = [
    (REHASH, 0x1451e90, dict(lea_from=0x145171f),
     "hashbrown RawTable<(Address, alloy_rpc_types_eth::state::AccountOverride)>::reserve_rehash hasher closure "
     "(make_hasher with alloy_primitives FbBuildHasher<20>, key hash call 0x1452020); taken by reserve_rehash 0x14514a0"),
    (DROP, 0x29e8140, dict(calls=ACCOUNT_OVERRIDE_DROP),
     "<hashbrown RawTable<(Address, alloy_rpc_types_eth::state::AccountOverride)> as Drop>::drop; element drop "
     "0x29ef890 = drop_in_place<AccountOverride> (copy with 2 callers)"),
    (DROP, 0x2a03780, dict(calls=ACCOUNT_OVERRIDE_DROP),
     "<hashbrown RawTable<(Address, alloy_rpc_types_eth::state::AccountOverride)> as Drop>::drop; element drop "
     "0x29ef890 = drop_in_place<AccountOverride> (copy with 21 callers)"),
    (DEBUG, 0x2f1ea20, dict(strings=[b"ErrorObject", b"code", b"message", b"data"]),
     "<&jsonrpsee_types::error::ErrorObject as core::fmt::Debug>::fmt (derived Debug inlined: debug_struct "
     "ErrorObject with code, message, data)"),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def target_bytes(va, n):
    from elftools.elf.elffile import ELFFile
    with TARGET.open("rb") as f:
        for seg in ELFFile(f).iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= va < seg["p_vaddr"] + seg["p_filesz"]:
                f.seek(seg["p_offset"] + va - seg["p_vaddr"])
                return f.read(n)
    raise ValueError(hex(va))


def extract(objdir):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    out = dict()
    for o in sorted(glob.glob(str(objdir) + "/target/release/deps/*.rcgu.o")):
        if "no-opt" in o:
            continue
        with open(o, "rb") as fh:
            if fh.read(4) != bytes([0x7f, 0x45, 0x4c, 0x46]):
                continue
        e = ELFFile(open(o, "rb"))
        st = e.get_section_by_name(".symtab")
        if st is None:
            continue
        for sym in st.iter_symbols():
            for prefix, *_ in PLAN:
                if sym.name.startswith(prefix) and sym["st_size"] and sym["st_info"]["type"] == "STT_FUNC":
                    a, n, ix = sym["st_value"], sym["st_size"], sym["st_shndx"]
                    rel = []
                    for rs in e.iter_sections():
                        if isinstance(rs, RelocationSection) and rs["sh_info"] == ix:
                            rel += [dict(offset=r["r_offset"] - a, width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                    for r in rs.iter_relocations() if a <= r["r_offset"] < a + n]
                    assert prefix not in out or out[prefix][1] == e.get_section(ix).data()[a:a + n], prefix
                    out[prefix] = (sym.name, e.get_section(ix).data()[a:a + n], sorted(rel, key=lambda r: r["offset"]))
    return out


def generate(objdir):
    found, records, blob, at = extract(objdir), [], b"", dict()
    for prefix, va, check, label in PLAN:
        symbol, body, rel = found[prefix]
        if prefix not in at:
            at[prefix], blob = len(blob), blob + body
        tgt = target_bytes(va, len(body))
        cmp = byte_progress.compare(body, tgt, rel)
        records.append(dict(id=WINDOW_PREFIX + "%x" % va, start=va, end=va + len(body), bytes=len(body), label=label,
                            check=dict((k, v if not isinstance(v, list) else [s.decode() for s in v]) for k, v in check.items()),
                            source_symbol=symbol, source_offset=at[prefix], source_body_sha256=sha(body),
                            target_body_sha256=sha(tgt), relocation_qualified=cmp["relocation_qualified"],
                            raw_equal=body == tgt, relocations=rel))
    doc = dict(schema_version=1, issue=11389, target_sha256=sha(TARGET.read_bytes()), records=records)
    (HERE / "bodies.bin").write_bytes(blob)
    (HERE / "census.json").write_text(json.dumps(doc, indent=1) + chr(10), encoding="utf-8")


def rel32(va, b, off):
    return va + off + 4 + int.from_bytes(b[off:off + 4], "little", signed=True)


def verify():
    doc, blob = json.loads((HERE / "census.json").read_text(encoding="utf-8")), (HERE / "bodies.bin").read_bytes()
    for r in doc["records"]:
        body = blob[r["source_offset"]:r["source_offset"] + r["bytes"]]
        tgt = target_bytes(r["start"], r["bytes"])
        assert sha(body) == r["source_body_sha256"] and sha(tgt) == r["target_body_sha256"], r["id"]
        assert byte_progress.compare(body, tgt, r["relocations"])["relocation_qualified"], r["id"]
        refs = [rel32(r["start"], tgt, x["offset"]) for x in r["relocations"]]
        c = r["check"]
        if "calls" in c:
            assert c["calls"] in refs, r["id"]
            note = "calls %#x" % c["calls"]
        if "strings" in c:
            got = [s for s in c["strings"] if any(target_bytes(x, len(s)) == s.encode() for x in refs)]
            assert got == c["strings"], (r["id"], got)
            note = "references strings " + ",".join(got)
        if "lea_from" in c:
            ins = target_bytes(c["lea_from"], 7)
            assert ins[1] == 0x8d and rel32(c["lea_from"], ins, 3) == r["start"], r["id"]
            note = "address taken by lea at %#x" % c["lea_from"]
        print("%#x %d B relocation-qualified, raw-equal %s, %d relocation fields; %s" % (
            r["start"], r["bytes"], r["raw_equal"], len(r["relocations"]), note))
    print("%d windows, %d bytes, all relocation-qualified" % (len(doc["records"]), sum(r["bytes"] for r in doc["records"])))


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    windows = []
    for i, r in enumerate(records):
        windows.append(dict(
            id=r["id"], label=r["label"], component="foundation", dependency="vendored-crates", target="node115",
            start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
            source=dict(path=rel + "/bodies.bin", encoding="binary", offset=r["source_offset"], length=r["bytes"],
                        body_sha256=r["source_body_sha256"]),
            source_kind="published-crate rebuild (RE-011 evm-rpc server-macro build, rustc 1.95.0 ThinLTO, 16 codegen units)",
            boundary_basis="Complete .eh_frame .text FDE equal to one rustc 1.95.0 ThinLTO function outside relocation fields",
            evidence=rel + "/census.json",
            relocations=dict(path=rel + "/census.json", pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={rel + "/census.json": census_sha, rel + "/bodies.bin": bodies_sha}, windows=windows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--generate", type=Path)
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    verify()
