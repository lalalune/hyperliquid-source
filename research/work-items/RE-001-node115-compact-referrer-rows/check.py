"""RE-001 #3929. Verify referrer_states row serializers in the compact fee tracker."""
import csv
import json
from pathlib import Path
import runpy
import re
import struct
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
ITEMS = Path("research/work-items")
base = runpy.run_path(str(ITEMS/"RE-004-fees-referrer-row/census.py"))
from vaults_registry_i3925 import load, upsert_windows
from byte_progress import digest

target, pretty = base["target"], base["pretty"]
KEYS = {b"c": 0x7b9af8, b"n": 0x7b9b11, b"s": 0x7b9b41, b"b": 0x7b9b3b, b"n_per_bucket": 0x7b9de2}
EDGE = {
    "write_map_len": (0x3d4f9a0, 0x3d4f6d0), "write_array_len": (0x3d50540, 0x3d50270),
    "write_str": (0x41c6610, 0x41c6110), "write_uint": (0x3d51450, 0x3d517e0),
    "do_reserve_and_handle": (0x43bd910, None), "_Unwind_Resume": (0x63f0a50,)*2,
    "collect_seq": (0x4164080, 0x4191f60), "PartialEq": (0x3d246e0,)*2,
    "drop_in_place": (0x452c110,)*2,
}
ROWS = [(0x3c1f7c0, 1468, 0x414f7c4, 444), (0x3c1fd80, 968, 0x414f8c1, 424)]


EXPECTED_README_MD_EXACT = ['# RE-001 #3929 · Referrer rows in the compact fee tracker', '', 'Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Baseline 8601f56194. Static analysis only, no gate requested.', '', '## Evidence', '', 'Both full ELF VA ranges have empty attribution in the s3 residual ledger.', 'RE-004-fees-referrer-row excluded them. Its own two registered functions', 'are distinct. The chain below rechecks the key and dispatch from #115,', 'including both branches of the serializer under RE-004-fees-time-writers.', '', 'At 0x3c1450c in 0x3c13960 the RIP-relative load names referrer_states', '(0x7b9cba, 15 bytes). After selecting r15+0x8d0 at 0x3c1452a, the', 'call at 0x3c145c5 reaches 0x414f2d0. It dispatches to both row writers.', 'The borrowed writer passes the s field to 0x4191f60, which reaches', '0x3c1f260 directly and 0x3c1f100 via 0x41bcd10. See comparison.json', 'for the exact edges, symbols, target hex, relocations and frame records.', '', '| Call | Writer (exclusive end) | Vec | Raw | Outside RELA | LSDA |', '|---|---|---|---|---|---|', '| 0x414f7c4 | 0x3c1f7c0..0x3c1fd7c | owned | 1393/1468 | 1372/1372 | 0x2f7d88 |', '| 0x414f8c1 | 0x3c1fd80..0x3c20148 | borrowed | 888/968 | 872/872 | 0x2f7dd4 |', '', 'The serializer model omits empty c and s and zero n, b and n_per_bucket.', 'Borrowed reads the keys from 0x7b9af8, 0x7b9b11, 0x7b9b41, 0x7b9b3b', 'and 0x7b9de2 in order c,n,s,b,n_per_bucket. Owned embeds the names.', 'The 80-byte layout and field types are supported by the writer and the', 'prior decoder/row work. Exact source names remain inferred.', '', '## Implementation and controls', '', 'build.sh reuses MIT probes RE-004-fees-referrer-row and', 'RE-001-i3914-l1-map-eq-and-cmp-wave2. It puts the generic map definition,', "iterator and PartialEq in the serializer's module, renaming the private", 'iterator enum to avoid an alias collision. This is a code generation', 'experiment. Original module boundaries remain unknown. The unchanged', 'separate-module control yields the same lengths but a compare with one', 'and jne in place of compare with zero and je for the s field. Offsets', '+444,+445 and +424,+425 are outside every relocation. The new builds', 'match both instruction pairs, including the serializer flag offsets', '+27 and +11. No instruction bytes are patched.', '', 'The two release builds agree on each full STT_FUNC, relocation records,', 'literal contents and unwind bytes. Only numeric .llvm suffixes on local', 'symbol names are ignored across builds. Both name lists are retained.', 'All 48 fields are four bytes wide with addend -4. The checker places', 'observed #115 destination or GOT slot minus four minus field address.', 'Each placement agrees in full. Each single low-bit change fails placed', 'equality. Cleanup slot 0x64df4c0 resolves to 0x1680cab and the resume', 'PLT slot to _Unwind_Resume. CIE personality, FDE pointers, remaining', 'CFI and both 52-byte exception tables are checked separately.', 'Rust tests exercise row offsets, all field subsets, map representations,', 'named and positional encodings and numeric boundaries.', '', 'These are placement checks. The linker addresses come from #115. Several', 'callees have different extents, including PartialEq (834 vs 399), both', 'collect_seq helpers and drop glue. No credit for callees, the pretty JSON', 'probe, unrelated copies, global data, vtables or whole-image identity.', 'Next resolve the 399-byte equality implementation at 0x3d246e0 against', 'the actual Address/Timed pair instead of a layout representative.', '', '## Reproduce', '', 'From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,', 'Rust 1.95.0 (59807616e), LLVM 22.1.2. The locked token-info-writers', 'workspace supplies dependencies. The build uses 16 CGUs, ThinLTO,', 'overflow checks, -O, inline thresholds 200 and 120, unswitch threshold', '150 and v0 symbols. Only independent tests execute. Use the indicated', 'names because generated source paths affect LLVM symbol suffixes.', '', '    set -eo pipefail', '    p=research/work-items/RE-001-node115-compact-referrer-rows', '    (cd "$p" && sha256sum -c MANIFEST.sha256)', '    bash "$p/build.sh" i69left', '    bash "$p/build.sh" i69right', '    python3 "$p/check.py" i69left i69right | diff -u "$p/offline.log" -', '    make verify catalogue-check', '', 'For initial registration append --register to the checker command and', 'run make catalogue. The checker uses vaults_registry_i3925 and fp-fees.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def inspect(left, right):
    data = Path(target.BINARY).read_bytes()
    sha = target.check_digest(data)
    img = target.Image(data)
    fs = target.Fdes(img)
    tools = pretty.image_tools(data)
    read = tools[0]
    base["references"](data, tools, fs)
    state = fs.range_of(0x3c1450c)["start"]
    assert read(0x3c1450c, 7) == b"\x48\x8d\x35"+struct.pack("<i",0x7b9cba-0x3c14513)
    assert read(0x7b9cba, 15) == b"referrer_states"
    assert read(0x3c1452a, 7) == bytes.fromhex("498db7d0080000")
    parent = 0x414f2d0
    edges = [(state, 0x3c145c5, parent), (0x4191f60, 0x4192308, 0x3c1f260),
             (0x4191f60, 0x419219e, 0x41bcd10), (0x41bcd10, 0x41bce48, 0x3c1f100)]
    edges.extend((parent, site, a) for a, _, site, _ in ROWS)
    for caller, site, dest in edges:
        assert (site, dest) in base["calls"](img, fs, caller)
    with (ITEMS/"RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as src:
        scope = {r[0]: r[1:] for r in csv.reader(src, delimiter="\t") if not r[-1]}
    candidates = base["extract"](left)
    repeat = base["extract"](right)
    for _, length, _, _ in ROWS:
        x, y = candidates[length], repeat[length]
        assert x[:2] == y[:2] and x[3:] == y[3:]
        for f, g in zip(x[2], y[2], strict=True):
            def stable(field):
                return dict(field, symbol=re.sub(r"\.llvm\.[0-9]+$", "", field["symbol"]))
            assert stable(f) == stable(g)
    control = base["extract"](left+"-old")
    assert control == base["extract"](right+"-old")
    # Parameterize the original checker with the destinations for this placement.
    bind = base["bind"]
    bind.__globals__.update(KEYS=KEYS, EDGE=EDGE)
    blob, records = b"", []
    for i, (va, size, site, changed) in enumerate(ROWS):
        frame = fs.range_of(va)
        assert scope[hex(va)][:2] == [hex(va+size), str(size)]
        assert frame["start"] == va and frame["end"] == va+size
        sym, body, fields, obj, cie, lsda = candidates[size]
        assert len(body) == size and "10Serializer"+("I" if i == 0 else "QI")+"NtNt" in sym
        raw = read(va, size)
        bound = bind(fields, i, fs, read)
        assert base["calls"](img, fs, va) == [(va+f["offset"]-1, f["symbol_va"]) for f in bound if f["kind"] == 4]
        mask = [{k:f[k] for k in ("offset","width","kind","addend","label")} for f in bound]
        stats = pretty.compare(body, raw, mask)
        assert stats["relocation_qualified"]
        old = control[size][1]
        assert [x["offset"] for x in control[size][2]] == [x["offset"] for x in fields]
        negative = pretty.compare(old, raw, mask)
        assert negative["non_relocation_difference_offsets"] == [changed, changed+1]
        assert old[changed:changed+2] == b"\x01\x75" and body[changed:changed+2] == b"\x00\x74"
        placed = bytearray(body)
        for field in bound:
            pos = field["offset"]
            struct.pack_into("<i", placed, pos, field["symbol_va"]-va-pos-4)
        assert placed == raw
        for j in range(size):
            bad = bytearray(raw)
            bad[j] ^= 1
            assert bad != placed
        unwind = base["unwind"](frame, obj, cie, lsda, tools)
        records.append(dict(start=va, end=va+size, symbol=sym, source_offset=len(blob),
                            source_body_sha256=digest(body), target_body_sha256=digest(raw),
                            target_hex=raw.hex(), comparison=stats, control=negative,
                            control_sha256=digest(old), repeat_symbols=[f["symbol"] for f in repeat[size][2]], relocations=mask, bindings=bound,
                            frame=unwind, caller_site=site))
        blob += body
    return blob, dict(target_sha256=sha, records=records, edges=edges, key_va=0x7b9cba)


def register(doc, blob, report):
    assert HERE.parent == ITEMS
    src, ev = str(HERE/"bodies.bin"), str(HERE/"comparison.json")
    windows = []
    existing = load()["windows"]
    for i, r in enumerate(doc["records"]):
        a = r["start"]
        key = f"node115-fees-compact-referrer-{a:x}"
        for w in existing:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > a:
                assert w["id"] == key
        label = "referrer_states row MessagePack into "+("borrowed Vec" if i else "owned Vec")
        windows.append(dict(id=key, component="fees", target="node115",
                            start=a, end=r["end"], evidence=ev, label=label,
                            boundary_basis="Complete FDE and post-ThinLTO STT_FUNC with matching unwind",
                            source_kind="Rust 1.95.0 ThinLTO derived Referrer Serialize",
                            source=dict(path=src, offset=r["source_offset"], length=r["end"]-a,
                                        encoding="binary", body_sha256=r["source_body_sha256"]),
                            target_body_sha256=r["target_body_sha256"],
                            relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    upsert_windows(windows, shard="research/byte-windows/fp-fees.json",
                   evidence={src: digest(blob), ev: digest(report)})


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    assert __debug__ and sys.argv[3:] in ([], ["--write"], ["--register"])
    assert sys.argv[1] != sys.argv[2]
    blob, doc = inspect(*sys.argv[1:3])
    report = (json.dumps(doc, indent=1)+"\n").encode()
    for name, content in [("bodies.bin", blob), ("comparison.json", report)]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(content)
        assert (HERE/name).read_bytes() == content
        print(name, digest(content))
    print("Linux x86-64 #115", doc["target_sha256"])
    for r in doc["records"]:
        stat = r["comparison"]
        print(hex(r["start"]), hex(r["end"]), stat["raw_equal_bytes"], "raw,",
              stat["non_relocation_bytes"], "stable,", len(r["bindings"]), "fields, old differences",
              r["control"]["non_relocation_difference_offsets"])
    print("Both builds agree. All byte mutations rejected after placement.")
    if sys.argv[3:] == ["--register"]:
        register(doc, blob, report)
