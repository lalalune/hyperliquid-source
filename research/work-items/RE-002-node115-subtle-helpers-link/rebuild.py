"""Verify the two subtle Choice helpers and adjacent linked source ranges in Linux node 115."""
import argparse
from collections import defaultdict
from hashlib import sha256
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile
import tomllib
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
Z = HERE.parent/"RE-002-node115-zmij-source-link/rebuild.py"
if sha256(Z.read_bytes()).hexdigest() != "ee5cf808484e47c61c5ddc3599794090bec4249eb43a9694f58acac9a5e58b03":
    raise ValueError("changed alignment proof")
z = SimpleNamespace(**runpy.run_path(str(Z)))
db, digest, require = z.db, z.digest, z.require
SNAPSHOT = "d362f2425681c685ea2f3395092f1a13b2393dbd6af71340bf7b8bb9a14a72e0"
LOCK = "dd37a7842bf17817ccdf1ce65e8499c252ad2b9fb9c84682fe7627072e59c6e2"
SV1 = "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557"
TRAIT = "951aa2f3907688da0573b5044c11cd277e9a812116adef74db0741bdac360ebd"
QUICK = "b355cd1599762a7ae98cbce81cf50df7150f81afaa1bc24337eff50b42cc8e6b"
INPUTS = {
    "p256-keccak-sha2": ["ba3e162d3bfbae8d70f879803ddb35a60eba7702a3b41636ebd806488303a1b4",
                         "c54470630c6570212addd0df51dcf64d04d4dfa5c17900499c2c7bdb799966b5"],
    "curve25519": ["88232f147ebbc677b073d01ee320615d653ef2f1d14bb0d8265b5f160cc348f7",
                   "f16e29c38c93cd49d5d175974d70ed376a78336902a455fb63083dd321262da5"],
}
RUNS = ((0x1675ff0, 0x16912f0), (0x5caca20, 0x5cae530))


def packet(name):
    return HERE.parent/("RE-002-node115-"+name+"-link")


def load(args):
    node = db.checked(ROOT/"artifacts/node/115/hl-node", db.prior.TARGET)
    frames = {r["start"]: r for r in db.prior.fde_extents(node)[1] if r["section"] == ".text"}
    elf = ELFFile(io.BytesIO(node))
    sec = elf.get_section_by_name(".text")
    left, right = db.bounds(elf, ".got")
    got = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8 and left <= r["r_offset"] < right}
    ledger = json.loads(db.checked(args.snapshot, SNAPSHOT))
    old = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    report = dict(target_sha256=db.prior.TARGET, registry_sha256=SNAPSHOT, lock_sha256=LOCK, sv1_sha256=SV1,
                  callers=INPUTS, anyarg_sha256=TRAIT, quicksort_sha256=QUICK, archives={}, references=[])
    return SimpleNamespace(frames=frames, text=sec.data(), base=sec["sh_addr"], got=got, old=old,
                           pins=ledger["evidence_sha256"], report=report)


def expected(e, x):
    return e.text[x-e.base:e.frames[x]["end"]-e.base]


def compile_units(e, args):
    manifest = HERE.parent/"RE-002-node115-thinlto-std-vendor-census/sv1/Cargo.lock"
    old = tomllib.loads(db.checked(manifest, SV1).decode())
    lock = tomllib.loads(db.checked(HERE/"probe/Cargo.lock", LOCK).decode())
    matched = []
    for name, prefix, unit in (("subtle", "_ZN6subtle9black_box", "choice_bodies"),
                               ("subtle-ng", "_ZN9subtle_ng9black_box", "subtle_ng")):
        pkg, = [p for p in lock["package"] if p["name"] == name]
        require(pkg in old["package"], "prior lock")
        stem = name+"-"+pkg["version"]
        raw = db.checked(args.cache/(stem+".crate"), pkg["checksum"])
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            def read(path):
                return tar.extractfile(stem+"/"+path).read()
            require(tomllib.loads(read("Cargo.toml").decode())["package"]["license"] == "BSD-3-Clause" and
                    read("LICENSE") == (HERE/(name+"-LICENSE")).read_bytes(), "upstream notice")
            commit = json.loads(read(".cargo_vcs_info.json"))["git"]["sha1"]
            e.report["archives"][stem] = dict(sha256=digest(raw), commit=commit)
        path, = args.subtle_dir.glob("lib"+unit+"-*.rlib")
        choices = []
        for member in subprocess.check_output(["ar", "t", path], text=True).splitlines():
            if not member.endswith(".o"):
                continue
            obj = db.Object(subprocess.check_output(["ar", "p", path, member]))
            for sym, _, j, v in obj.syms:
                if j and sym.startswith(prefix):
                    require(v == 0 and obj.names[j] == ".text."+sym and not obj.relocations(j), "plain helper")
                    choices.append((name, sym, j, obj.data(j)))
        body, = choices
        matched.append(body)
    require(matched[0][3] == matched[1][3] and len(matched[0][3]) == 11, "same helper")
    return matched


def methods(e, objects):
    raw = objects[0][3]
    candidates = sorted(x for x, f in e.frames.items() if f["end"]-x == len(raw) and expected(e, x) == raw)
    slots = {p: dest for p, dest in e.got.items() if dest in candidates}
    require(len(candidates) == len(slots) == 2 and sorted(slots.values()) == candidates, "two complete copies")
    e.report["slots"] = slots
    data, rows = bytearray(), []
    aliases = [[name, sym, i] for name, sym, i, _ in objects]
    for (name, sym, i, body), (source, (report_hash, code_hash)), count in zip(objects, INPUTS.items(), [7, 4], strict=True):
        path = packet(source)
        old = json.loads(db.checked(path/"linked-comparison.json", report_hash))
        image = db.checked(path/"linked-code.bin", code_hash)
        require(old["target_sha256"] == db.prior.TARGET, "caller target")
        refs = []
        for row in old["records"]:
            for field in row["fields"]:
                if "black_box" not in field["name"]:
                    continue
                va = row["start"] if "start" in row else old["base"]+row["offset"]
                off = row["offset"]
                caller = image[off:off+e.frames[va]["end"]-va]
                require(digest(caller) == row["sha256"] and caller == expected(e, va), "complete external caller")
                p, chosen, other = field["offset"], field["destination"], field["control_destination"]
                require(field["kind"] == 9 and field["addend"] == -4 and set(slots) == {chosen, other} and
                        field["name"].split("17h")[0] == sym.split("17h")[0], "named source references")
                # Relink only the disjoint caller's source field to both
                # slots. Neither helper contains any relocations.
                def trial(slot):
                    return caller[:p]+struct.pack("<i", slot-4-va-p)+caller[p+4:]
                wrong = trial(other)
                require(trial(chosen) == caller and wrong != caller, "other GOT slot")
                refs.append([row["id"], va, p, chosen, other, digest(wrong)])
        require(len(refs) == count, "complete caller census")
        slot, = {r[3] for r in refs}
        e.report["references"].extend(refs)
        x = slots[slot]
        end = e.frames[x]["end"]
        require(not any(r["start"] < end and x < r["end"] for r in e.old.values()), "no prior overlap")
        wrong = bytes([body[0]^1])+body[1:]
        shifted = e.text[x-e.base+1:end-e.base+1]
        require(body == expected(e, x) and wrong != body and shifted != body, "helper controls")
        build = dict(unit=name, section_index=i, symbol=sym, fields=[], controls=[[0, digest(wrong)]],
                     mutation="xor_first_byte", control_offset=0, control_sha256=digest(wrong))
        rows.append(dict(id=f"node115-choice-{x:x}", component="foundation", dependency="vendored-crates",
                         start=x, end=end, fde=e.frames[x]["fde"], offset=len(data), status="new", slot=slot,
                         builds=[build], aliases=aliases, unlinked_sha256=digest(body), sha256=digest(body),
                         shifted_sha256=digest(shifted), before_raw_equal_bytes=len(body)))
        data.extend(body)
    require([r["start"] for r in rows] == candidates, "two disjoint roles")
    return rows, data


def align(e, rows, data, tmp):
    quick = db.checked(packet("clap-quicksort")/"linked-text.bin", QUICK)
    proof = json.loads(db.checked(packet("clap-anyarg")/"linked-comparison.json", TRAIT))
    trait = db.checked(packet("clap-anyarg")/"linked-code.bin", proof["code_sha256"])
    extra = {r["start"]: r for r in proof["records"] if 0x16760d0 <= r["start"] < 0x1676190}
    require(len(extra) == 3, "the previous three AnyArg and Display rows")
    new = {r["start"]: r for r in rows}
    inputs, prior, runs, image = {}, [], [], bytearray()
    for first, stop in RUNS:
        starts = sorted(x for x in e.frames if first <= x < stop)
        parts, joined = [], bytearray()
        pos = first
        for x in starts:
            end = e.frames[x]["end"]
            length = end-x
            if x in new:
                off = new[x]["offset"]
                body = data[off:off+length]
            elif x in extra:
                r = extra[x]
                off = r["offset"]
                body = trait[off:off+length]
                require(r["sha256"] == digest(body), "checked AnyArg image")
                prior.append([r["id"], x, length, "anyarg", off, digest(body)])
            else:
                row = e.old[x]
                src = row["source"]
                path, off = src["path"], src["offset"]
                if 0x1678860 <= x < 0x168be60:
                    path, off = "quicksort", x-0x1678860
                    body = quick[off:off+length]
                else:
                    if path not in inputs:
                        inputs[path] = db.checked(ROOT/path, e.pins[path])
                    body = inputs[path][off:off+length]
                require(end == row["end"] and src["body_sha256"] == row["target_body_sha256"] == digest(body),
                        "prior exact "+hex(x))
                prior.append([row["id"], x, length, path, off, digest(body)])
            require(body == expected(e, x), "complete body "+hex(x))
            if x%16:
                require(x == pos == parts[-1]["end"], "packed methods")
                parts[-1]["end"] = end
            else:
                require(x == (pos+15)&-16, "adjacent method")
                parts.append(dict(start=x, end=end, offset=len(joined)))
            joined.extend(body)
            pos = end
        text = z.align_text(tmp, parts, joined, first)
        require(text == e.text[first-e.base:stop-e.base], "unmasked complete range")
        runs.append(dict(first=first, stop=stop, bytes=len(text), offset=len(image), padding=len(text)-len(joined),
                         methods=len(starts), sha256=digest(text)))
        image.extend(text)
    e.report.update(previously_covered=prior, previous_images={k: e.pins[k] for k in inputs})
    return runs, image


def rebuild(args, tmp):
    e = load(args)
    rows, data = methods(e, compile_units(e, args))
    runs, text = align(e, rows, data, tmp)
    e.report.update(records=rows, runs=runs, code_bytes=len(data), code_sha256=digest(data), text_sha256=digest(text))
    return {"linked-code.bin": data, "linked-text.bin": text,
            "linked-comparison.json": (json.dumps(e.report, separators=(",", ":"), sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("snapshot", "cache", "subtle-dir"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = rebuild(args, Path(tmp))
    for name, content in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(content)
        else:
            require((HERE/name).read_bytes() == content, "changed "+name)
        print(digest(content), name)
