"""Compare unwind and exception records of l1-shared windows with those of linked rebuilds.

Static analysis only: node 115 and the probes are read as data and never run. The probes are built
from the committed sources of twelve earlier packets.

  python3 research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/verify.py           check records.json
  python3 research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/verify.py --write   regenerate it
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LOGIC = ROOT / "research/work-items/RE-010-node115-action-logic-byte-matches"
E2 = ROOT / "research/work-items/RE-007-node115-stream-e2-logic-byte-matches/lib.rs"
READERS = ROOT / "research/work-items/RE-001-node115-l1shared-high-readers"
ITEMS = ROOT / "research/work-items"
CARGO = {
    "readers": (READERS / "probe", "nonce", {"RUSTFLAGS": "-C save-temps"}),
    "tracker": (ITEMS / "RE-010-node115-signature-tracker-add/probe", "signature_tracker_probe", {}),
    "quorum": (ITEMS / "RE-010-node115-l1-shared-quorum-and-get-twins/probe", "libl1_shared_quorum_probe.so", {}),
    "nonces": (ITEMS / "RE-010-node115-l1-shared-nonce-set-byte-matches/harness", "l1_shared_nonces", {}),
    "pair": (ITEMS / "RE-010-node115-signature-tracker-pair-add/probe", "signature_pair_probe", {}),
    "erase": (ITEMS / "RE-010-node115-agent-erase-identity/probe", "agent_erase_probe", {}),
    "chain_ext": (ITEMS / "RE-010-node115-chain-ext-address-sets/probe", "chain_ext_probe", {}),
    "begin_block": (ITEMS / "RE-010-node115-begin-block-identity/probe", "begin_block_probe", {}),
    "ladder": (ITEMS / "RE-010-node115-ladder-identity/probe", "ladder_probe", {}),
    "wrappers": (ITEMS / "RE-010-node115-l1-shared-wrappers-identity/probe", "l1_shared_wrappers_probe", {}),
}
EXTRA = [
    (0x368FA30, 2894, "tracker", "signature_tracker_probe3add"),
    (0x5377DF0, 1060, "quorum", "get_quorum_537"),
    (0x53779C0, 1060, "quorum", "get_quorum_537"),
    (0x5373810, 670, "quorum", "6quorum"),
    (0x3687710, 654, "quorum", "6quorum"),
    (0x3686FC0, 766, "quorum", "6quorum"),
    (0x2923C30, 353, "nonces", "NonceSet$GT$11deserialize"),
    (0x5B07C50, 353, "nonces", "NonceSet$GT$11deserialize"),
    (0x4227D30, 337, "nonces", "NonceSet$GT$11deserialize"),
    (0x368EEB0, 2943, "pair", "signature_pair_probe3add"),
    (0x3BE79A0, 1241, "erase", "7Tracker5erase"),
    (0x46E7FF0, 968, "chain_ext", "chain_ext_probe4set1"),
    (0x46E83C0, 968, "chain_ext", "chain_ext_probe4set2"),
    (0x46E87C0, 968, "chain_ext", "chain_ext_probe4set3"),
    (0x2BDF270, 1662, "begin_block", "5State11begin_block"),
    (0x5483850, 1779, "begin_block", "10step_block"),
    (0x38BDDF0, 569, "ladder", "15generate_ladder"),
    (0x46E8B90, 1335, "wrappers", "11init_gated5"),
    (0x46AA250, 136, "wrappers", "17decimal_scaler_w1"),
]
FLAGS = ["--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
E2_MANGLED = "_ZN36node115_stream_e2_logic_byte_matches"
E2_SYMBOLS = {0x1543CE0: E2_MANGLED + "31l1_shared_node_role_4_visit_str", 0x57C3C90: E2_MANGLED + "31l1_shared_node_role_4_visit_str",
              0x1553730: E2_MANGLED + "31l1_shared_node_role_fmt_display"}


def pairs():
    out = []
    for w in json.loads((LOGIC / "records.json").read_text())["windows"]:
        if w["component"] == "l1-shared" and w["pool"] == "std_logic":
            name = w["compiled_section"][len(".text."):]
            out.append((int(w["start_va"], 16), int(w["size"]), w["pool"], name.rsplit("17h", 1)[0]))
    for start, name in E2_SYMBOLS.items():
        out.append((start, None, "e2", name))
    for group in json.loads((READERS / "records.json").read_text())["groups"]:
        for rec in group["records"]:
            out.append((rec["start"], rec["end"] - rec["start"], "readers", group["symbol"]))
    return sorted(out + EXTRA, key=lambda row: row[0])


class Image:
    def __init__(self, path):
        self.data = Path(path).read_bytes()
        with open(path, "rb") as f:
            elf = ELFFile(f)
            self.segments = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments()
                             if s["p_type"] == "PT_LOAD"]
            tab = elf.get_section_by_name(".symtab")
            self.symbols = [(s.name, s["st_value"], s["st_size"]) for s in tab.iter_symbols()
                            if s["st_info"]["type"] == "STT_FUNC" and s["st_size"]] if tab else []
        _, fdes = eh_frame_records(self.data)
        self.fdes = {f["start"]: f for f in fdes}

    def at(self, va):
        for v, o, z in self.segments:
            if v <= va < v + z:
                return o + va - v
        raise ValueError(f"{va:#x} is not loaded")

    def symbol(self, name, size=None):
        hits = sorted({(v, z) for n, v, z in self.symbols if (n == name or n.startswith(name + "17h")
                       or (size and name in n)) and (size is None or z == size)})
        if len(hits) != 1:
            raise ValueError(f"{name}: {len(hits)} symbols")
        return hits[0]


def uleb(data, at):
    value = shift = 0
    while True:
        byte = data[at]
        at += 1
        value |= (byte & 127) << shift
        shift += 7
        if byte < 128:
            return value, at


def instructions(image, va, is_cie):
    at = image.at(va)
    length = int.from_bytes(image.data[at:at + 4], "little")
    end, body = at + 4 + length, at + 8
    if not is_cie:
        n, pos = uleb(image.data, body + 8)
        return {}, image.data[pos + n:end].rstrip(b"\0").hex()
    stop = image.data.index(b"\0", body + 1)
    aug = image.data[body + 1:stop].decode()
    code, pos = uleb(image.data, stop + 1)
    data_align, pos = uleb(image.data, pos)
    ra, pos = image.data[pos], pos + 1
    n, pos = uleb(image.data, pos)
    head = dict(augmentation=aug, code_align=code, data_align_raw=data_align, ra=ra,
                personality="P" in aug, augmentation_bytes=n)
    return head, image.data[pos + n:end].rstrip(b"\0").hex()


def exception_table(image, va, size):
    if va is None:
        return None
    data, at = image.data, image.at(va)
    if data[at] != 0xFF:
        raise ValueError("landing-pad base present")
    types, at = data[at + 1], at + 2
    type_end = None
    if types != 0xFF:
        offset, at = uleb(data, at)
        type_end = at + offset
    if data[at] != 1:
        raise ValueError("call sites are not uleb128")
    length, at = uleb(data, at + 1)
    end, sites = at + length, []
    while at < end:
        row = []
        for _ in range(4):
            value, at = uleb(data, at)
            row.append(value)
        if row[0] + row[1] > size or row[2] >= size:
            raise ValueError("call site outside its function")
        sites.append(row)
    return dict(type_encoding=types, call_sites=sites,
                action_and_type_bytes=None if type_end is None else type_end - end)


def record(image, start, size):
    fde = image.fdes.get(start)
    if fde is None or fde["end"] - start != size:
        raise ValueError(f"{start:#x}: no unwind record of length {size}")
    cie_head, cie_code = instructions(image, fde["cie"], True)
    _, fde_code = instructions(image, fde["fde"], False)
    return dict(cie=dict(cie_head, instructions=cie_code), fde_instructions=fde_code,
                lsda=exception_table(image, fde["lsda"], size))


def build(tmp):
    def run(cmd, **kw):
        subprocess.run(cmd, check=True, capture_output=True, **kw)
    lib, std = tmp / "libe2b_lib.rlib", LOGIC / "std_logic"
    rustc = ["rustc", "+1.95.0"] + FLAGS
    run(rustc + ["--crate-name", "e2b_lib", "--crate-type=lib", "-C", "lto=thin", str(std / "e2b_lib.rs"),
                 "-o", str(lib)], cwd=tmp)
    run(rustc + ["--crate-name", "action_logic_std", "--extern", f"e2b_lib={lib}", "-C", "lto=thin",
                 str(std / "main.rs"), "-o", str(tmp / "std_logic")], cwd=tmp)
    run(rustc + ["--crate-type=rlib", "--crate-name=node115_stream_e2_logic_byte_matches", "--emit=obj",
                 "-o", str(tmp / "e2.o"), str(E2)], cwd=tmp)
    run(["cc", "-shared", "-Wl,--unresolved-symbols=ignore-all", "-o", str(tmp / "e2"),
         str(tmp / "e2.o")])
    for name, (src, binary, extra) in CARGO.items():
        env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / f"{name}-target"), **extra)
        run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--manifest-path",
             str(src / "Cargo.toml")], env=env)
        shutil.copy(tmp / f"{name}-target/release/{binary}", tmp / name)
    return {name: Image(tmp / name) for name in ("std_logic", "e2", *CARGO)}


def compare(target, probes):
    registry = {w["start"]: w for w in load_registry(ROOT)["windows"] if w.get("target") == "node115"}
    rows = []
    for start, size, pool, name in pairs():
        at, have = probes[pool].symbol(name, size if pool in CARGO and pool != "readers" else None)
        size = size or have
        if have != size:
            raise ValueError(f"{name}: probe length {have}, window {size}")
        node, probe = record(target, start, size), record(probes[pool], at, size)
        w = registry.get(start, {})
        same = {k: node[k] == probe[k] for k in ("cie", "fde_instructions", "lsda")}
        rows.append(dict(start=hex(start), size=size, pool=pool, symbol=name, window=w.get("id"),
                         component=w.get("component"), registered_extent=w.get("end") == start + size,
                         node=node, equal=same, probe={k: probe[k] for k in same if not same[k]}))
    return rows


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/verify.py', '0x1543ce0  234 e2        l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x1553730  106 e2        l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x2923c30  353 nonces    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '0x2bdf270 1662 begin_block l1-shared extent=True cie=True fde_instructions=True lsda=True sites=6', '0x3686fc0  766 quorum    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=7', '0x3687710  654 quorum    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=7', '0x368eeb0 2943 pair      l1-shared extent=True cie=True fde_instructions=True lsda=True sites=9', '0x368fa30 2894 tracker   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=9', '0x38bcb80  110 std_logic l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x38bddf0  569 ladder    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=5', '0x3be79a0 1241 erase     l1-shared extent=True cie=True fde_instructions=True lsda=True sites=6', '0x421a3c0  347 std_logic l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x421a520  347 std_logic l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x4227d30  337 nonces    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '0x469a0e0  162 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '0x469a190  188 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '0x469a280   58 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x46aa250  136 wrappers  l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x46e7ff0  968 chain_ext l1-shared extent=True cie=True fde_instructions=True lsda=True sites=9', '0x46e83c0  968 chain_ext l1-shared extent=True cie=True fde_instructions=True lsda=True sites=9', '0x46e87c0  968 chain_ext l1-shared extent=True cie=True fde_instructions=True lsda=True sites=9', '0x46e8b90 1335 wrappers  l1-shared extent=True cie=True fde_instructions=True lsda=True sites=5', '0x46f3fc0  240 std_logic l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x50ba870  188 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '0x50ba930   58 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x5373810  670 quorum    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=7', '0x53779c0 1060 quorum    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=6', '0x5377df0 1060 quorum    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=6', '0x5483850 1779 begin_block l1-shared extent=True cie=True fde_instructions=True lsda=True sites=6', '0x57c3c90  234 e2        l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x57c3c90  234 readers   l1-shared extent=True cie=True fde_instructions=True lsda=True sites=0', '0x5b07c50  353 nonces    l1-shared extent=True cie=True fde_instructions=True lsda=True sites=3', '32/32 records equal in CIE, CFA instructions and exception table', '', '$ python3 -m unittest -v tests.test_l1_shared_unwind_rebuilt_115', 'test_node_records_reproduce (tests.test_l1_shared_unwind_rebuilt_115.L1SharedUnwindRebuilt115.test_node_records_reproduce) ... ok', 'test_rebuilt_records_are_equal (tests.test_l1_shared_unwind_rebuilt_115.L1SharedUnwindRebuilt115.test_rebuilt_records_are_equal) ... ok', 'test_records_are_not_interchangeable (tests.test_l1_shared_unwind_rebuilt_115.L1SharedUnwindRebuilt115.test_records_are_not_interchangeable) ... ok', '', '----------------------------------------------------------------------', 'Ran 3 tests in 114.906s', '', 'OK']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if hashlib.sha256(TARGET.read_bytes()).hexdigest() != SHA:
        raise ValueError("target is not node 115")
    target = Image(TARGET)
    with tempfile.TemporaryDirectory(prefix="l1_shared_unwind_") as td:
        rows = compare(target, build(Path(td)))
    rustc = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    live = dict(schema_version=1, issue=3914, target_sha256=SHA, rustc=rustc, records=rows)
    path = PACKET / "records.json"
    if args.write:
        path.write_text(json.dumps(live, indent=1) + "\n")
    if json.loads(path.read_text()) != live:
        raise ValueError("records.json differs from the rebuild")
    for r in rows:
        lsda = r["node"]["lsda"]
        sites = len(lsda["call_sites"]) if lsda else 0
        eq = " ".join(f"{k}={v}" for k, v in r["equal"].items())
        print(f"{r["start"]} {r["size"]:4} {r["pool"]:9} {r["component"]} extent={r["registered_extent"]} {eq} sites={sites}")
    good = sum(all(r["equal"].values()) for r in rows)
    print(f"{good}/{len(rows)} records equal in CIE, CFA instructions and exception table")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"verify: {error}", file=sys.stderr)
        sys.exit(1)
