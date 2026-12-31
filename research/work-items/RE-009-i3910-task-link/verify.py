"""RE-009 #3910. Verify two fully placed Rust sections plus their dispatch and unwind data."""
import argparse
import json
from pathlib import Path
import sys

from image import HERE, HIDE, JOIN, SHA, TASK, WORK, filtered, offset, one, require, sha
from bindings import task_table
from predict import compiler_inputs, predict, relocate

sys.path.insert(0, "tools")
from byte_progress import compare


def reject(f, why):
    try:
        f()
    except ValueError:
        return
    raise ValueError("bad control accepted: " + why)


def hidden_pass(image, inputs, filler):
    v = filtered(image, filler)
    for a in HIDE:
        reject(lambda: v.read(a, 1), "guarded read")
    code, data, witnesses = predict(v, inputs)
    require({**{a: len(b) for a, (b, _) in code.items()},
             **{p: len(b) for _, _, p, b in data}} == HIDE, "predicted bounds")
    if filler:
        table = witnesses["table"]
        for i in range(7):
            p = table+8*i
            target = v.relative[p]
            v.relative[p] = v.relative[witnesses["range_table"]+8*i]
            if v.relative[p] == target:
                # The two factories can legitimately share a callback.
                v.relative[p] = v.relative[table+8*((i+1) % 7)]
            reject(lambda: task_table(v), "wrong task slot")
            v.relative[p] = target
    return code, data, witnesses


def strict_test(image, va, placed):
    where = offset(va)
    target = image[where:where+len(placed)]
    require(placed == target, f"{va:#x} differs at " + str(
        [i for i, (x, y) in enumerate(zip(placed, target)) if x != y]))
    for i in range(len(target)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(not compare(bad, target, [])["raw_equal"], f"mutation {va+i:#x}")
    reject(lambda: compare(placed[:-1], target, []), "truncated comparison")
    for shift in (-1, 1):
        changed = image[where+shift:where+shift+len(target)]
        require(not compare(placed, changed, [])["raw_equal"], f"shift {va:#x}")
    return target


def controls(a, raw, fields, target, info):
    for i, field in enumerate(fields):
        wrong = dict(field, reference=field["reference"]+1)
        changed = relocate(a, raw, fields[:i]+[wrong]+fields[i+1:])
        incomplete = relocate(a, raw, fields[:i]+fields[i+1:])
        require(changed != target and incomplete != target, "shifted or missing reference")
        if field["kind"] == 22:
            bad = bytearray(raw)
            bad[field["offset"]-2] ^= 2
            reject(lambda: relocate(a, bad, fields), "invalid IE instruction")
    if a == TASK:
        selected = one({r["reference"] for r in fields if r["role"] == "reader"})
        for copy in info["reader_copies"]:
            if copy != selected:
                swapped = [dict(r, reference=copy) if r["role"] == "reader" else r for r in fields]
                changed = relocate(a, raw, swapped)
                require(changed != target and compare(raw, changed, fields)["relocation_qualified"],
                        "alternate reader copy")
    else:
        swapped = [dict(r, reference=info["slots"]["try_read_output"])
                   if r["role"] == "poll_drop" else r for r in fields]
        require(relocate(a, raw, swapped) != target, "wrong task role")


def run():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "wrong Linux x86-64 node")
    print("RE-009 #3910 Linux x86-64 node #115", SHA)
    inputs = compiler_inputs()
    plan = hidden_pass(image, inputs, 0xcc)
    require(plan == hidden_pass(image, inputs, 0), "filler-dependent plan")
    code, data, info = plan
    print("withheld", len(HIDE), "ranges", sum(HIDE.values()), "bytes, identical predictions for cc/00")
    print(f'parent {info["parent"]:#x} -> spawn {info["factory"]:#x} -> table {info["table"]:#x}',
          [hex(a) for a in info["slots"].values()])
    print("reader candidates", [hex(a) for a in info["reader_copies"]])
    print("poll drop row matches", len(info["row_cleanup_candidates"]), "one with Pending and error tags")
    docs, constants = [], []
    placed, static = bytearray(), bytearray()
    for a, (body, fields) in code.items():
        src = bytes.fromhex(inputs[a]["body"])
        target = strict_test(image, a, body)
        controls(a, src, fields, target, info)
        stats = compare(src, target, fields)
        require(stats["relocation_qualified"], "non-field differences")
        item = dict(start=a, end=a+len(body), source_offset=len(placed),
                    raw_sha256=sha(src), target_body_sha256=sha(target), placed_sha256=sha(body),
                    fields=fields, residual=[], placed_equal=len(body), **stats)
        docs.append(item)
        placed.extend(body)
        print(f'{a:#x}..{a+len(body):#x} raw {stats["raw_equal_bytes"]}/{len(body)}',
              f'outside {stats["equal_non_relocation_bytes"]}/{stats["non_relocation_bytes"]}',
              f'fields {len(fields)}/{len(fields)} placed {len(body)}/{len(body)}',
              "no remaining masks", sha(body))
    for a, section, va, body in data:
        target = strict_test(image, va, body)
        key = {".eh_frame": "fde", ".gcc_except_table": "lsda"}.get(section)
        if key is None:
            # RELA addends in the task's object table, no implicit addends.
            raw = bytes(len(body))
        else:
            raw = bytes.fromhex(inputs[a][key])
        stats = compare(raw, target, [])
        constants.append(dict(owner=a, address=va, section=section, size=len(body),
                              source_offset=len(static), raw_sha256=sha(raw), placed_sha256=sha(body),
                              raw_equal=stats["raw_equal_bytes"], differences=stats["raw_difference_offsets"]))
        static.extend(body)
        print(f'{section} {va:#x} raw {stats["raw_equal_bytes"]}/{len(body)} placed {len(body)}/{len(body)}',
              sha(body))
    print("PASS 87 shifts and omissions, 8 TLS instruction changes, 7 table swaps,",
          "reader copies, wrong join drop, 2491 byte flips, truncations and +/-1 shifts")
    return dict(target_sha256=SHA, witnesses=info, records=docs, data_records=constants), placed, static


def replacements(path, doc):
    """Write optional rows for review. Never change the registry."""
    base = WORK/HERE.name
    proof = str(base/"records.json")
    rows, data = [], []
    for r, shard in zip(doc["records"], ("fp-storage", "dep-vendored-crates-06"), strict=True):
        reg = Path(f"research/byte-windows/{shard}.json")
        old = one(x for x in json.loads(reg.read_bytes())["windows"] if x["start"] == r["start"])
        if old.get("evidence") == proof:
            old = old["prior_candidate"]
        require(old["target_body_sha256"] == r["placed_sha256"] and old["dependency"] == "vendored-crates"
                and old["source"]["body_sha256"] == r["raw_sha256"], "registry drift")
        new = dict(old)
        new.pop("relocations")
        new.update(source=dict(path=str(base/"placed.bin"), encoding="binary",
                               offset=r["source_offset"], length=r["bytes"], body_sha256=r["placed_sha256"]),
                   evidence=proof, prior_candidate=old,
                   source_kind=old["source_kind"] + " with compiler fields placed from sibling task and ELF evidence")
        if r["start"] == JOIN:
            new["label"] = ("Tokio JoinHandle::poll for the archive point output "
                            "(992-byte stand-in, compiled with 1.53.1, 0x2e4b3d0)")
        rows.append(new)
    for r in doc["data_records"]:
        p = r["address"]
        data.append(dict(id=f"node115-storage-task-link-{p:x}", target="node115", component="storage",
                         label=f'Archive task {r["section"]} for {r["owner"]:#x}',
                         dependency="vendored-crates", address=p, size=r["size"], section=r["section"],
                         target_body_sha256=r["placed_sha256"], evidence=proof,
                         source=dict(path=str(base/"data.bin"), encoding="binary", offset=r["source_offset"],
                                     length=r["size"], body_sha256=r["placed_sha256"]),
                         source_kind="Rust compiler record placed with adjacent dispatch or unwind references",
                         boundary_basis="Complete compiler section or FDE qualified by neighboring records"))
    refs = {str(base/n): sha((HERE/n).read_bytes()) for n in ("records.json", "placed.bin", "data.bin")}
    path.write_text(json.dumps(dict(windows=rows, data_windows=data, evidence_sha256=refs), indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--replacements", type=Path)
    args = parser.parse_args()
    doc, code, data = run()
    for name, blob in (("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()),
                       ("placed.bin", code), ("data.bin", data)):
        if args.write:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, "replay drift " + name)
    if args.replacements:
        replacements(args.replacements, doc)
