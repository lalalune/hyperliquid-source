"""Compare both nested routers against one unplaced Rust object."""
import importlib.util
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import unwind_compare_115 as unwind

PREV = HERE.parent / "RE-010-node115-key-selector-body" / "verify.py"
spec = importlib.util.spec_from_file_location("key_body", PREV)
k = importlib.util.module_from_spec(spec)
spec.loader.exec_module(k)
d, check = k.d, k.require
SIZE = 873
COPIES = [(0x4e0fd10, 0x915b34, 0x551cb40), (0x4e10080, 0x915ca4, 0x5536770)]
# Destination observations by method. Recording first, timed second.
BINDINGS = {
    "user_outcome": (0x567dc10, 0x567dc10),
    "send_to_evm_with_data": (0x58c1ac0, 0x58c1900),
    "cdeposit": (0x59d9710, 0x59d9710),
    "system_spot_send": (0x58693a0, 0x58693a0),
    "hip3_deploy": (0x52564e0, 0x5256bd0),
    "from_iter": (0x451e890, 0x451e890),
    "batch_modify": (0x5132e70, 0x5132e10),
    "withdraw3": (0x59da560, 0x59da560),
    "cancel_by_cloid": (0x5133320, 0x51332c0),
    "system_send_asset": (0x58c09b0, 0x58c08c0),
    "send_asset": (0x59daa00, 0x59da980),
    "liquidate": (0x523f770, 0x523f770),
    "spot_send": (0x59d9bb0, 0x59d9cb0),
    "orders": (0x50f9e10, 0x50fa0d0),
    "usd_class_transfer": (0x58c1260, 0x58c1260),
    "sub_account_transfer": (0x532fb00, 0x532fb00),
    "net_child_vault_positions": (0x534ac70, 0x534ac70),
    "agent_send_asset": (0x5868e40, 0x5868dc0),
    "hip3_liquidator_transfer": (0x5349ec0, 0x5349d90),
    "cancel": (0x5208750, 0x52086f0),
    "create_vault": (0x532ead0, 0x532ead0),
    "vault_distribute": (0x532fb00, 0x532fb00),
    "vault_modify": (0x532ed40, 0x532ed40),
    "activate_outcome_deployer": (0x59f7360, 0x59f7360),
    "vault_transfer": (0x532fb00, 0x532fb00),
    "system_usd_class_transfer": (0x534b410, 0x534b410),
    "asset": (0x50f9720, 0x50fba80),
    "cdeposit2": (0x5434c30, 0x5434c30),
    "outcome_deploy": (0x4fea550, 0x4fea550),
}


def compile_with_frame(files):
    with TemporaryDirectory(dir=k.key.ROOT / "work") as temp:
        for name, data in files.items():
            (Path(temp) / name).write_text(data)
        subprocess.run(["rustc", "+1.95.0", *k.FLAGS, "kroot.rs"], cwd=temp, check=True)
        raw = (Path(temp) / "kroot.o").read_bytes()
    result = k.key.extract(d.Object(raw))
    obj = unwind.Object(raw)
    (sec, offset, size), = [(sec, off, n) for names, sec, off, n in obj.functions()
                            if result[0] in names]
    check(size == SIZE and obj.body(sec, offset, size)[0] == result[1], "frame owner")
    return result, obj.frame(sec, offset)


def compare_frame(compiled, target):
    check(compiled and target and unwind.cause(compiled, target) == "equal", "unwind")
    check(target["range"] == SIZE and target["personality"] is None and
          target["lsda"] is None, "exception data")
    for field in ("cie", "cfa"):
        for i in range(len(target[field])):
            damaged = bytearray(target[field])
            damaged[i] ^= 1
            bad = dict(target)
            bad[field] = bytes(damaged)
            check(unwind.cause(compiled, bad) != "equal", "frame control")
    check(unwind.cause(compiled, dict(target, range=SIZE-1)) == "range", "short frame")
    return dict(compiled=compiled, target=target)


def compile_nested():
    files = k.key.inputs()
    # The parent gives the selector a Nested reference, including on recursion.
    src = files["key_selector.rs"]
    src = src.replace("impl<V> Action<", "impl<V> crate::dispatch::Nested<")
    src = src.replace("match self {", "match &*self.inner {")
    files["key_selector.rs"] = src.replace("nested.inner.select_keys", "nested.select_keys")
    files["kroot.rs"] = files["kroot.rs"].replace("Action::<Payload, V>::select_keys",
                                                  "Nested::<Payload, V>::select_keys")
    k.key.SIZE = SIZE
    obj = compile_with_frame(files)
    check(obj == compile_with_frame(files), "router build drift")
    return {key: d.digest(value.encode()) for key, value in files.items()}, obj


def append(doc, bodies):
    inputs, ((sym, source, jumps, rels), compiled) = compile_nested()
    frames = unwind.load_target()
    image = d.read_target(d.NODE.read_bytes())
    check(doc["target_sha256"] == d.SHA, "target")
    doc.update(router_inputs=inputs, router_flags=k.FLAGS, helpers={})
    labels = d.variants()
    prior = k.key.prior()
    check(len(jumps) == len(prior) == len(labels) == 92, "arm count")
    check(len(rels) == 30 and {r["method"] for r in rels} == set(BINDINGS) | {"table"}, "methods")
    for copy, (start, table, wrapper) in enumerate(COPIES):
        check(image.exact_fde(start) == (start, start+SIZE), "extent")
        check(image.exact_fde(wrapper) == (wrapper, wrapper+2281), "parent")
        call = wrapper+0x5cf
        site = image.offset(call)
        check(image.blob[site] == 0xe8 and
              call+5+struct.unpack_from("<i", image.blob, site+1)[0] == start, "parent call")
        pos = image.offset(start)
        target = image.blob[pos:pos+SIZE]
        native = d.decode(target, start)
        entries = struct.unpack_from("<92i", image.blob, image.offset(table))
        expected = [start+j-table for j in jumps]
        check(list(entries) == expected, "switch layout")
        for i in range(92):
            bad = list(entries)
            bad[i] ^= 1
            check(bad != expected, "table control")
        fields = []
        for r in rels:
            off = r["offset"]
            method = r["method"]
            dest = table if method == "table" else BINDINGS[method][copy]
            check((r["kind"], r["addend"], r["width"]) ==
                  (2 if method == "table" else 4, -4, 4), "field type")
            check(source[off:off+4] == bytes(4), "unplaced field")
            if method == "table":
                check(off == 31 and target[28:31] == bytes.fromhex("488d0d"), "table lea")
            else:
                check(native[start+off-1].mnemonic == "call", "direct call")
                _, end = image.exact_fde(dest)
                p = image.offset(dest)
                doc["helpers"][hex(dest)] = dict(end=end, sha256=d.digest(image.blob[p:p+end-dest]))
            check(start+off+4+struct.unpack_from("<i", target, off)[0] == dest, "destination")
            fields.append(dict(r, target_va=dest))
        calls = {r["offset"]-1: r for r in fields if r["kind"] == 4}
        seen = set()
        routes = []
        for i, row in enumerate(prior):
            arm = start+jumps[i]
            path = k.key.walk(native, arm)
            kind = row["kind"]
            edge = None
            if kind == "empty":
                check(path[-1].mnemonic == "ret", "empty set")
            elif kind == "nest":
                check(i == 52 and arm == start+0x2d and
                      target[45:53] == bytes.fromhex("4883c608488b7618") and
                      path[-1].op_str == "r8", "recursion")
            else:
                method = labels[i] if kind == "fwd8" else k.key.DEST[kind][1]
                edge = path[-1].address
                check(calls[edge-start]["method"] == method, "arm binding")
                seen.add(edge-start)
            routes.append(dict(index=i, name=labels[i], arm=arm, call=edge))
        check(seen == calls.keys(), "unreached call")
        metrics = d.compare(source, target, fields)
        check(metrics["relocation_qualified"], "non-relocation mismatch")
        mask = {r["offset"]+i: r for r in fields for i in range(4)}
        for i in range(SIZE):
            bad = bytearray(target)
            bad[i] ^= 1
            if i in mask:
                r = mask[i]
                off = r["offset"]
                check(start+off+4+struct.unpack_from("<i", bad, off)[0] != r["target_va"], "redirect")
            else:
                check(not d.compare(source, bad, fields)["relocation_qualified"], "opcode control")
        frame = compare_frame(compiled, frames.frame(start))
        record = dict(frame=frame, start=start, end=start+SIZE, source_offset=len(bodies), name="nested_router",
                      index=52, caller=call, table=table, table_words=entries, routes=routes,
                      target_hex=target.hex(), symbol=sym, relocations=fields,
                      source_body_sha256=d.digest(source), target_body_sha256=d.digest(target),
                      rejected=SIZE+92, **metrics)
        doc["records"].append(record)
        print("nested_router", hex(call), "->", hex(start), hex(start+SIZE), "raw",
              record["raw_equal_bytes"], "/", SIZE, "outside fields", record["equal_non_relocation_bytes"],
              "/", record["non_relocation_bytes"], "rejected", record["rejected"])
    bodies.extend(source)
