"""evm-rpc lead (issue 3922): complete unmerged read-only literal sections at PC32 references.

MIT. compare() is RE-001-node115-rust-literal-rodata/replay.py compare() with one change: each build is a
folder under OUT (the --build-root of RE-011-i3922-evm-rpc-unwind-data-windows/extract.py) and every
relocatable object in it is loaded. register() is RE-001-i3925-vaults-rodata-literals/replay.py register()
with evm-rpc names. The rules are unchanged: consumer equal to its registered window outside zero-filled
relocation fields, a whole relocation-free .rodata.* input section reached by a PC32 field whose RIP operand
ends the instruction, payload equal without masks, unequal one byte to either side, three bit flips detected,
sections of other data-window packets skipped, owner of the first matching consumer.
"""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.with_name("RE-001-node115-rust-literal-rodata")))
_spec = importlib.util.spec_from_file_location(
    "node115_rust_literal_replay", HERE.with_name("RE-001-node115-rust-literal-rodata") / "replay.py")
lit = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(lit)
from dispatch import INDEX, bp, digest, objects, require, scan  # noqa: E402
import capstone
import struct

SH = (('RE-011-i3922-evm-rpc-batch4-objects', 'src'),
      ('RE-011-i3922-evm-rpc-server-macro', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-register-error-debug', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-log-bloom-filters', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-json-from-str', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-method-map-insert', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-tokio-timeouts', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-url-query-drop', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-tcp-connect-drop', 'target/release/deps'),
      ('RE-011-i3922-evm-rpc-fxhash-str', 'target/release/deps'),
      ('RE-011-i3922-forwarder-response-drops', 'release/deps'),
      ('RE-011-i3922-jsonrpsee-server-glue', 'x86_64-unknown-linux-gnu/release/deps'))
BUILDS = {p: p + '/' + sub for p, sub in SH}
REPORT = (HERE / "records.json").relative_to(ROOT).as_posix()
SOURCE = (HERE / "compiled.bin").relative_to(ROOT).as_posix()
lit.BUILDS, lit.REPORT, lit.SOURCE = BUILDS, REPORT, SOURCE


def compare(out, discover):
    node = scan.Node()
    wanted = lit.consumers(node, discover)
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    prior = bp.load_registry(ROOT, INDEX)["data_windows"]
    taken = bytearray(len(node.data))
    for r in prior:
        if r["section"] == ".rodata" and r["evidence"] != REPORT:
            a = r["address"]
            taken[a:a+r["size"]] = bytes([1])*r["size"]
    results = {}
    for k, harness in BUILDS.items():
        folder = out / harness
        require(folder.is_dir(), harness)
        for obj in objects.load([folder]):
            for _, (symbol, _, _, sec, value, length) in obj.funcs:
                if value or length != obj.secs[sec][4]:
                    continue
                refs = lit.inputs(obj, sec)
                if not refs:
                    continue
                code = obj.body(sec)
                for f, owner, dep in wanted.get((length, code[0]), ()):
                    raw = node.read(f, length)
                    if not lit.matches(code, obj.rela(sec), raw):
                        continue
                    sites = None
                    for off, pos, add, ro, align in refs:
                        a = f+off+struct.unpack_from("<i", raw, off)[0]-pos-add
                        n = obj.secs[ro][4]
                        if (a == 0x950b00 or a in results or a % align or node.section(a) != ".rodata"
                                or node.section(a+n-1) != ".rodata" or any(taken[a:a+n])):
                            continue
                        body = obj.body(ro)
                        if body != node.read(a, n):
                            continue
                        if sites is None:
                            sites = {}
                            for i in cs.disasm(raw, f):
                                if i.disp_size != 4 or i.disp_offset+4 != i.size:
                                    continue
                                if any(op.type == capstone.x86.X86_OP_MEM and
                                       op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands):
                                    sites[i.address-f+i.disp_offset] = i
                        i = sites.get(off)
                        if i is None or i.address+i.size+i.disp != a+pos+add+4:
                            continue
                        if body in (node.read(a-1, n), node.read(a+1, n)):
                            continue
                        for bit in (0, n//2, n-1):
                            bad = bytearray(body)
                            bad[bit] ^= 1
                            require(bp.compare_data(bad, body, [], {}, a)["raw_difference_offsets"]
                                    == [bit], "mutation")
                        record = dict(va=hex(a), size=n, build=k, consumer=hex(f), length=length,
                                      component=owner, dependency=dep, symbol=symbol,
                                      input_sha256=digest(code), section=obj.secs[ro][0],
                                      instruction=hex(i.address), raw=i.bytes.hex(), op=i.mnemonic,
                                      field=off, symbol_offset=pos, addend=add)
                        results[a] = record, body
        print(k, harness, "cumulative", len(results), sum(len(b) for _, b in results.values()))
    return results



def register(results, write):
    rows, records, data = [], [], bytearray()
    for a, (r, body) in sorted(results.items()):
        records.append(r)
        n = len(body)
        h = digest(body)
        row = dict(id=f"node115-evmrpc-literal-{a:x}", target="node115", component=r["component"],
                   label="Rust literal for " + r["consumer"], section=".rodata", address=a, size=n,
                   target_body_sha256=h,
                   source=dict(path=SOURCE, encoding="binary", offset=len(data), length=n, body_sha256=h),
                   source_kind="rustc 1.95.0 unmerged data",
                   boundary_basis="Complete relocation-free input section and PC32 reference",
                   evidence=REPORT, relocations=None)
        if r["dependency"]:
            row["dependency"] = r["dependency"]
        rows.append(row)
        data.extend(body)
    counts = Counter(r["consumer"] for r in records)
    stats = dict(bytes=len(data), sections=len(rows), consumers=len(counts),
                 distinct_payloads=len({digest(b) for _, b in results.values()}),
                 components=dict(sorted(Counter(r["component"] for r in records).items())),
                 builds=dict(sorted(Counter(r["build"] for r in records).items())),
                 instructions=dict(sorted(Counter(r["op"] for r in records).items())))
    print("node #115", scan.SHA256)
    print(json.dumps(stats, sort_keys=True), digest(data))
    report = (json.dumps(dict(target_sha256=scan.SHA256, builds=BUILDS, metrics=stats,
                              sections=records), indent=1, sort_keys=True) + "\n").encode()
    index = json.loads((ROOT / INDEX).read_bytes(), object_pairs_hook=bp.unique_object)
    require(index["targets"]["node115"]["sha256"] == scan.SHA256, "target")
    shards = {}
    for row in rows:
        owner = "fp-" + row["component"]
        if "dependency" in row:
            owner = "dep-" + row["dependency"] + "-" + row["component"]
        path = f"research/data-windows/{owner}-evm-rpc-literal.json"
        shard = shards.setdefault(path, dict(schema_version=1, windows=[], data_windows=[]))
        shard["data_windows"].append(row)
    if write:
        (ROOT / SOURCE).write_bytes(data)
        (ROOT / REPORT).write_bytes(report)
        index["evidence_sha256"].update({SOURCE: digest(data), REPORT: digest(report)})
        for path, shard in sorted(shards.items()):
            (ROOT / path).write_text(json.dumps(shard, separators=(",", ":"), sort_keys=True) + "\n")
            if path not in index.setdefault("shards", []):
                index["shards"].append(path)
        (ROOT / INDEX).write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")
    require((ROOT / SOURCE).read_bytes() == data and (ROOT / REPORT).read_bytes() == report
            and all(bp.load_registry(ROOT, path) == shard and path in index["shards"]
                    for path, shard in shards.items()), "replay")
    print("All input bytes equal without masks. Both shifts and three bit flips per section rejected.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="--build-root of RE-011-i3922-evm-rpc-unwind-data-windows/extract.py")
    parser.add_argument("--register", action="store_true")
    parser.add_argument("--discover", action="store_true",
                        help="search all currently registered eligible functions")
    args = parser.parse_args()
    register(compare(args.out, args.discover), args.register)
