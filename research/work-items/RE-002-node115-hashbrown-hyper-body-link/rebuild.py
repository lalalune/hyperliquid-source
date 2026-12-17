"""Check independently compiled Hyper Body destruction methods and their rejected variant."""
import argparse
import runpy
import json
import struct
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-maps-link/rebuild.py"))
I, M, G, F, S, J, PEER, PRIOR, digest, read, require = (
    A[k] for k in ("I", "M", "G", "F", "S", "J", "PEER", "PRIOR", "digest", "read", "require")
)

T = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-transport-link/rebuild.py"))
PRIMARY = "w6_h2_hyper_tokio_exact"
ALTERNATE = "hl_w17_conc"
FILES = {
    PRIMARY: {
        "Cargo.lock": "33d2a698b1540f51e6d9fa13c6526d966629de4c27840b82c85e31da162eba57",
        "Cargo.toml": "c19c724b538c68aa3f3a699ac9248d3e8b7676662d9b53fef55dc69e11f1b6aa",
        "src/main.rs": "fd69cc54adcd66bd1b1cc6c464580a476aea946425185632b4ed6a4b3472cf42"},
    ALTERNATE: {
        "Cargo.lock": "58eab5a97e0cba937bf4a4a5dd8c9b0a4c6ffda96c2ea936a1e93929b4d3b817",
        "Cargo.toml": "261f8c0f938be61b55d9e275c6b0a6c62097646dd3040e8ac90f8f6ed05b1f81",
        "bin_w17/Cargo.toml": "89efb17bad3fb294e0195de23da31be5f0862738c72975576c163e491892940b",
        "bin_w17/src/main.rs": "1b5fe1042030327b5d9c04d0be3bac17475d3efae17672995fb4ad2de537b39c",
        "lib_w17/Cargo.toml": "b1d0ea6bd39b47538675200361bc51311e716336d17c107cbc8befd58e8d56cc",
        "lib_w17/src/lib.rs": "d8e925c045f7e17d7030c081319ad16713d710e5519c27925f1f6390d73b3ada"}}
SYMBOL = "_ZN4core3ptr44drop_in_place$LT$hyper..body..body..Body$GT$17h"
BODY = "31e18f5a6b8f7783687875b6ae5dbceaee16da7b7e9089bc9082944fa4596480"
NEGATIVE = "b2837ab929f2637b92e1570bc9557e03ac5d1a7fc927541f9c1e526d49821128"


OWNERS = {
    "research/byte-windows/fde-twins-component.json":
        "ae5463dc9cf470914df4a8ef64879f3557e5bcb568d5e86a46f52d92df6e23b1",
    "research/byte-windows/fp-evm-rpc.json":
        "4c845a890c3bb385903984917dac6221b1a3da6061d94df43e645ac8802b9da3"}
TWINS = "research/work-items/RE-001-node115-foundation-fde-twins/windows-component.json"
FORWARD = "research/work-items/RE-011-i3922-forwarder-response-drops/"
PROOF = {
    TWINS: "68a993973a3ba09792f8b4858e227fd11147fd5808284e6fd59c876d5c503266",
    FORWARD+"bodies.bin": "3e5c9c59165fcdbfaa1ea40e5d34f15cb308f77eb05eb4507c98b6833898420d",
    FORWARD+"records.json": "d00e257f7a8dcd33454f5aa14eb573026382d3dcd392407e2cec37fb80d44576"}


def ownership(args, members, facts, expected_sites=None):
    sites = {v: group for group, hits in members.values() for v in hits}
    inputs = {}
    for name, expected in (OWNERS | PROOF).items():
        raw = (args.claims / name).read_bytes()
        require(digest(raw) == expected, "immutable first-party owner or proof")
        inputs[name] = raw
    claims = {}
    for path in OWNERS:
        for w in json.loads(inputs[path])["windows"]:
            v = w["start"]
            if v not in sites:
                continue
            require(w["target"] == "node115" and w["component"] == "evm-rpc" and
                    "dependency" not in w and v not in claims, "unchanged first-party scope")
            claims[v] = w
    require(set(claims) == (set(sites) if expected_sites is None else expected_sites), "complete active registry rows")
    docs = {path: json.loads(inputs[path]) for path in (TWINS, FORWARD+"records.json")}
    require(all(doc["target_sha256"] == S["TARGET"] for doc in docs.values()), "first-party binary")
    for v, w in claims.items():
        src = w["source"]
        _, _, code, refs = sites[v]
        offset, n = src["offset"], src["length"]
        require(src["path"] == FORWARD+"bodies.bin" and n == len(code) == w["end"]-v and
                inputs[src["path"]][offset:offset+n] == code and digest(code) == src["body_sha256"],
                "unaltered earlier compiler bytes")
        ptr = w["relocations"]
        key, index, field = ptr["pointer"]
        require(key == "records" and field == "relocations" and ptr["path"] == w["evidence"], "prior pointer")
        entry = docs[ptr["path"]][key][index]
        require(all(w[k] == entry[k] for k in ("start", "end", "target_body_sha256")) and
                entry["source_offset"] == offset and entry["source_body_sha256"] == digest(code),
                "first-party range and section")
        require([(j, k, a, 4) for j, k, a, _ in refs] ==
                [(r["offset"], r["type"], r["addend"], r["width"]) for r in entry[field]],
                "all earlier relocation fields")
        if w["evidence"] == TWINS:
            owner = claims[entry["canonical_start"]]
            require(w["id"] == entry["id"] and owner["id"] == entry["canonical"] and owner["source"] == src
                    and owner["evidence"] == FORWARD+"records.json", "twin and canonical ownership")
    facts.update(ownership=claims, provenance=OWNERS | PROOF)
    return claims, docs


def confirm_owners(result, claims, docs):
    """Only after final byte equality, compare the archived destination observations."""
    report = json.loads(result["linked-comparison.json"])
    records = {int(r["id"].rsplit("-", 1)[1], 16): r for r in report["records"]}
    count = 0
    for v, row in records.items():
        if v not in claims:
            require(row["dependency"] == "rust-core", "new dependency")
            continue
        w = claims[v]
        require(row.pop("dependency") is None and row["id"] == w["id"] and
                row["target_body_sha256"] == w["target_body_sha256"], "original component and target")
        row["component"] = w["component"]
        entry = docs[w["evidence"]]["records"][w["relocations"]["pointer"][1]]
        if w["evidence"] == TWINS:
            canonical = records[entry["canonical_start"]]
            for f, other, prev in zip(row["fields"], canonical["fields"], entry["relocation_destinations"], strict=True):
                require(f["destination"] == int(prev["va"], 16) and other["destination"] ==
                        int(prev["canonical_va"], 16) and f["kind"] == prev["kind"], "prior observations")
                count += 1
            entry = entry["comparison"]
        require(row["before_raw_equal_bytes"] == entry["raw_equal_bytes"], "prior raw evidence")
    report["prior_observations"] = count
    result["linked-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()
    return result


def members(p, root, checksum, facts):
    files = sorted(root.glob("**/deps/*.rcgu.o"))
    matches = []
    for path in files:
        blob = path.read_bytes()
        if SYMBOL.encode() not in blob or not blob.startswith(b"\x7fELF"):
            continue
        obj = ELFFile(BytesIO(blob))
        obj.filename = path.name
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not isinstance(s["st_shndx"], int):
                continue
            if not s.name.startswith(SYMBOL) or s["st_size"] != 694:
                continue
            group, hits = G["section"](p, obj, s)
            require(digest(group[2]) == checksum, "compiler drop method")
            matches.append((group, hits))
    require(len(matches) == (13 if checksum == BODY else 14), "all compiler aliases")
    first, sites = matches[0]
    def layout(group):
        return [(j, k, a) for j, k, a, _ in group[3]]
    require(all(hits == sites and layout(group) == layout(first) for group, hits in matches), "alias geometry")
    facts["aliases"][root.name] = [(group[0].filename, group[1].name) for group, _ in matches]
    facts["matches"][root.name] = sites
    obj, _, _, fields = first
    required = {s.name for _, _, _, s in fields if not isinstance(s["st_shndx"], int) and s.name not in p.imports}
    p.symbols = {}
    for path in files:
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF") or not any(name.encode() in blob for name in required):
            continue
        obj = ELFFile(BytesIO(blob))
        obj.filename = path.name
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s.name in required and isinstance(s["st_shndx"], int):
                p.symbols[s.name] = obj, s
    return first, sites


def tables(p, group, sites, facts):
    """Find all independently encoded copies of the four-arm switch."""
    obj, t, code, refs = group
    field, = [r for r in refs if r[1] == 2]
    j, k, a, s = field
    sec = obj.get_section(s["st_shndx"])
    require(a == -4 and sec.name.startswith(".rodata._ZN4core3ptr44drop_in_place") and
            sec["sh_addralign"] >= 4 and sec.data() == bytes(16), "switch storage")
    rel = obj.get_section_by_name(".rela"+sec.name)
    offsets = []
    for i, r in enumerate(rel.iter_relocations()):
        target = obj.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        require(r["r_offset"] == 4*i and r["r_info_type"] == 2 and target["st_shndx"] == t["st_shndx"]
                and target["st_value"] == 0, "label relative to this function")
        offsets.append(r["r_addend"] - 4*i)
    starts = {ins.address for ins in p.md.disasm(code, 0)}
    require(len(offsets) == 4 and set(offsets) <= starts and p.base % 4 == 0, "switch labels")
    anchors = {v+offsets[0]: v for v in sites}
    result = {}
    for i, (delta,) in enumerate(struct.iter_unpack("<i", p.ro[:len(p.ro)//4*4])):
        q = p.base+4*i
        v = anchors.get(q+delta)
        if v is None:
            continue
        targets = [v+j for j in offsets]
        encoded = struct.pack("<4i", *(t-q for t in targets))
        if p.ro[4*i:4*i+16] == encoded:
            require(v not in result and p.ro[4*i+4:4*i+20] != encoded, "unique switch")
            result[v] = dict(base=q, destinations=targets, encoded=encoded.hex(), sha256=digest(encoded))
    require(set(result) == set(sites), "every compiled switch has an independent placement")
    facts["jump_tables"] = result
    return result


def plans(p, group, locations):
    obj, _, _, refs = group
    common, choices, support, labels, fields = {}, {}, {}, {}, []
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        fields.append((j, k, a, name))
        if k == 2:
            labels[name] = "table"
            continue
        options, role, proof = J["options"](p, obj, ref, locations)
        require(options, "nonempty compiler domain")
        labels[name], support[name] = role, proof
        if len(options) == 1:
            require(common.setdefault(name, options[0]) == options[0], "common compiler reference")
        else:
            require(choices.setdefault(name, options) == options, "repeated compiler reference")
    return common, choices, fields, labels, support


def receivers(p, group, choices, facts):
    """Corroborate the Receiver::drop alternatives from separate compiled cleanup glue."""
    obj, _, _, fields = group
    items = {j: (s.name or obj.get_section(s["st_shndx"]).name, s) for j, _, _, s in fields}
    method, wrapper, arc = items[284][0], items[564][0], items[307][0]
    stem = method.split("17h")[0]
    require("futures_channel..mpsc..Receiver" in stem and "drop_in_place" in wrapper and
            "9drop_slow" in arc and items[641][0] == arc, "Receiver specialization")
    x, y = p.resolve(obj, items[564][1])
    sec = x.get_section(y["st_shndx"])
    rel = x.get_section_by_name(".rela"+sec.name)
    names = {}
    for r in rel.iter_relocations():
        s = x.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
        names[r["r_offset"]] = (s.name, r["r_info_type"], r["r_addend"])
    require(len(sec.data()) == 90 and names[8] == (method, 4, -4) and
            names[38] == names[72] == (arc, 9, -4), "sibling references same methods")
    registered = {}
    for q, row in p.reg.items():
        if stem in row["label"]:
            require(p.frames[q] == row["end"] and digest(read(p.text, q, row["end"]-q)) ==
                    row["target_body_sha256"], "registered receiver method")
            registered[q] = row["id"]
    witnesses = {}
    for v in choices[wrapper]:
        require(v not in p.rows and p.frames[v]-v == 90, "outside cleanup FDE")
        code = read(p.text, v, 90)
        require(code[7] == 0xe8 and code[36:38] == b"\xff\x25" and code[70:72] == b"\xff\x15",
                "Receiver calls")
        def target(j):
            return v+j+4+struct.unpack_from("<i", code, j)[0]
        q, slot = target(8), target(38)
        require(q in p.frames and slot == target(72) and slot in p.got, "same Arc release slot")
        witnesses[v] = dict(callee=q, arc=slot, sha256=digest(code))
    candidates = {w["callee"] for w in witnesses.values() if w["arc"] in choices[arc]} & registered.keys()
    require(candidates, "registered receiver with separate caller")
    facts["receiver"] = dict(symbol=method, caller=wrapper, release=arc, witnesses=witnesses,
                             registered=registered, supported=sorted(candidates))
    return method, candidates


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], aliases={}, matches={},
                 inputs=FILES, rejected={})
    for h, files in FILES.items():
        for name, value in files.items():
            path = args.prior / A["W20"] / "harness" / h / name
            require(digest(path.read_bytes()) == value, "harness source")
    M["U"]["Q"]["global_slot"](p, "memcmp")
    locations = J["locations"](p)
    negative, rejected = members(p, args.build / ALTERNATE, NEGATIVE, facts)
    group, sites = members(p, args.build / PRIMARY, BODY, facts)
    require(len(sites) == 20 and not rejected, "all and only compatible native FDEs")
    require([(j, k, a) for j, k, a, _ in negative[3]] == [(j, k, a) for j, k, a, _ in group[3]],
            "same reference geometry")
    delta = [(j, a, b) for j, (a, b) in enumerate(zip(negative[2], group[2], strict=True)) if a != b]
    require([j for j, _, _ in delta] == list(range(244, 250)), "independent atomic variant")
    facts["alternative"] = dict(sha256=NEGATIVE, delta=delta)
    compiled, predicted, controls = {BODY: group}, {}, set()
    claims, docs = ownership(args, {0: (group, sites)}, facts, {0x174e090})
    for v in sites:
        uid = claims[v]["id"] if v in claims else f"node115-hyper-body-drop-{v:x}"
        G["register"](p, v, group, facts, identifier=uid, dependency=None if v in claims else "rust-core")
    switches = tables(p, group, sites, facts)
    template, options, fields, labels, support = plans(p, group, locations)
    method, alternatives = receivers(p, group, options, facts)
    facts["strict_misses"] = {}
    for v in sorted(sites):
        common, choices = dict(template), dict(options)
        for _, k, _, name in fields:
            if k == 2:
                common[name] = switches[v]["base"]
                support[name] = switches[v]
        try:
            I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        except ValueError as error:
            require(str(error).startswith(("tied scores at", "no solution at")), "original helper set")
            facts["strict_misses"][v] = str(error)
        choices[method] = list(choices[method])+sorted(alternatives-set(choices[method]))
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        if not choices:
            facts["fixed_only"].append(v)
        else:
            (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = dict(log, ordered=choices)
        links = []
        reject = bytearray(negative[2])
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            struct.pack_into("<i", reject, j, q-v-j+a)
            link = F["field"](ref, labels[name], q, support[name])
            if name in choices:
                link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
            controls.add((v, j, q+8))
            links.append(link)
        native = read(p.text, v, len(reject))
        mismatches = [(j, a, b) for j, (a, b) in enumerate(zip(reject, native, strict=True)) if a != b]
        require(mismatches == delta, "wrong atomic variant survives all bindings")
        facts["rejected"][v] = dict(sha256=digest(reject), differences=mismatches)
        predicted[v] = links, []
    require(len(facts["strict_misses"]) == 17, "initial helper misses")
    return confirm_owners(G["finish"](p, compiled, predicted, facts, controls), claims, docs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
