"""RE-009 #3923. Match root visitors behind a tail jump or a direct call, and one left open by the census."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import importlib.util
import json
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def load(kind):
    spec = importlib.util.spec_from_file_location(
        "root_" + kind, HERE.parent / f"RE-002-node115-elf-root-{kind}/replay.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KINDS = {k: load(k) for k in ("maps", "lists", "sets", "shapes", "visitors")}
V = KINDS["visitors"]
require, digest, SHA = V.require, V.digest, V.SHA
MAX_LENGTH = 1200


def thunk_model(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sym, = elf.get_section_by_name(".symtab").get_symbol_by_name("forward")
        section = elf.get_section(sym["st_shndx"])
        require(sym["st_size"] == section.data_size, "STT_FUNC size")
        r, = elf.get_section_by_name(".rela" + section.name).iter_relocations()
        require(r["r_info_type"] == V.PLT32, "tail jump edge")
        return dict(kind="thunk", origin="thunk.rs", body=section.data().hex(), fields=[dict(
            offset=r["r_offset"], kind=V.PLT32, addend=r["r_addend"], role="body")])


def all_models(build):
    """Retained models of the sibling packets, then the layouts this packet adds."""
    out = []
    for kind, module in KINDS.items():
        rows = json.loads((module.HERE / "records.json").read_bytes())["models"]
        out += [dict(m, kind=kind, origin=module.HERE.name, origin_model=i) for i, m in enumerate(rows)]
    for kind in ("maps", "lists"):
        rows = KINDS[kind].extract(build / kind / "out")
        out += [dict(m, kind=kind, origin="rows.py", origin_model=i) for i, m in enumerate(rows)]
    return out


def descriptors(image):
    """Visit method of every five-word RELRO descriptor, with (header, size, alignment)."""
    out = defaultdict(list)
    ro, = [s for s in image.sections if s["name"] == ".data.rel.ro"]
    for place in range(ro["address"], ro["address"] + ro["size"] - 39, 8):
        if not {place + 24, place + 32} <= image.relative.keys():
            continue
        try:
            size, align = image.vtable(place)
        except ValueError:
            continue
        if align in (1, 2, 4, 8, 16):
            out[image.relative[place + 24]].append([place, size, align])
    return out


def branches(image, start, engine):
    """(instruction VA, destination) of each direct branch that leaves the FDE."""
    end = image.fdes[start]
    for address, size, name, operand in engine.disasm_lite(image.read(start, end-start, ".text"), start):
        if operand.startswith("0x") and (name == "call" or name[0] == "j"):
            target = int(operand, 16)
            if not start <= target < end:
                yield address, target


def population(image):
    """Bodies reached from a descriptor method: {body: {"own", "thunk" or "call": [(method, branch VA)]}}."""
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    found, thunks = defaultdict(lambda: defaultdict(list)), {}
    rows = descriptors(image)
    for method in sorted(rows):
        found[method]["own"] = [[method, method]]
        end = image.fdes[method]
        code = image.read(method, end-method, ".text")
        for address, target in branches(image, method, engine):
            if target in image.fdes:
                kind = "thunk" if len(code) == 5 and code[0] == 0xE9 else "call"
                found[target][kind].append([method, address])
                if kind == "thunk":
                    thunks[method] = target
    return rows, found, thunks


class Reader:
    """The sibling packets reader without a copy of the rest of the file per call."""

    def __init__(self, image):
        self.data, self.spans = memoryview(image.data), [
            (s["address"], s["address"] + s["size"], s["offset"], s["name"]) for s in image.sections]

    def __call__(self, address, size, name=None):
        for low, high, offset, section in self.spans:
            if low <= address and address + size <= high:
                require(name in (None, section), "section")
                return bytes(self.data[offset+address-low:offset+address-low+size])
        raise ValueError("unmapped address")


class Matcher:
    def __init__(self):
        self.target = KINDS["shapes"].Target()
        self.image = self.target.image
        self.image.read = Reader(self.image)
        self.groups = KINDS["lists"].helpers()

    def edges(self, model, code, start, receivers):
        kind, image = model["kind"], self.image
        if len(model["body"]) != 2*len(code):
            return None
        try:
            if kind == "maps":
                return KINDS[kind].match(model, code, start, image)
            if kind in ("lists", "sets"):
                return KINDS[kind].match(model, code, start, image, self.groups)
            if kind == "shapes":
                return KINDS[kind].match(model, code, start, self.target)
        except ValueError:
            return None
        for count in range(2, 10):
            try:
                known = receivers or [[model["size"], model["align"]]]
                return KINDS[kind].match(model, code, start, known, image, count)
            except ValueError:
                continue
        return None


def receiver(model):
    if model["kind"] == "maps":
        return KINDS["maps"].RECEIVER
    if model["kind"] == "visitors":
        return [model["size"], model["align"]]
    r = model["receiver"]
    return list(r) if isinstance(r, (list, tuple)) else [r, 8]


def replay(models, thunk, credited):
    """All matches outside the sibling packets. A thunk is kept when the body behind it matches."""
    matcher = Matcher()
    image = matcher.image
    rows, found, thunks = population(image)
    records, unmatched = [], []
    for start in sorted(found):
        length = image.fdes[start] - start
        if start in credited or not 100 <= length <= MAX_LENGTH:
            continue
        code = image.read(start, length, ".text")
        direct = [r[1:] for k in ("own", "thunk") for m, _ in found[start][k] for r in rows[m]]
        hits = []
        for i, m in enumerate(models):
            edges = matcher.edges(m, code, start, direct)
            if edges and all(r == receiver(m) for r in direct):
                hits.append((i, edges))
        if not hits:
            if found[start]["thunk"]:
                unmatched.append([start, length])
            continue
        i, edges = hits[0]
        body = bytes.fromhex(models[i]["body"])
        records.append(dict(
            start=start, end=start+length, model=i, sha256=digest(code), edges=edges, fits=[i for i, _ in hits],
            raw_equal=sum(a == b for a, b in zip(body, code)), receivers=direct,
            thunks=found[start]["thunk"], calls=found[start]["call"]))
    known = {r["start"] for r in records} | credited
    body = bytes.fromhex(thunk["body"])
    for method, target in sorted(thunks.items()):
        if target not in known:
            continue
        code = image.read(method, 5, ".text")
        records.append(dict(start=method, end=method+5, model=len(models), sha256=digest(code), fits=[len(models)],
                            edges=[target], raw_equal=sum(a == b for a, b in zip(body, code)),
                            receivers=[r[1:] for r in rows[method]], thunks=[], calls=[]))
    models = models + [thunk]
    used = sorted({i for r in records for i in r["fits"]})
    for r in records:
        r["model"] = used.index(r["model"])
        r["fits"] = [used.index(i) for i in r["fits"]]
    return dict(target_sha256=SHA, descriptor_methods=len(rows), thunks=len(thunks),
                unmatched=unmatched, models=[models[i] for i in used],
                records=sorted(records, key=lambda r: r["start"]))


def sibling_rows():
    """FDEs the sibling packets already match."""
    return {r["start"] for m in KINDS.values()
            for r in json.loads((m.HERE / "records.json").read_bytes())["records"]}


def image_of(models):
    return b"".join(bytes.fromhex(m["body"]) for m in models)


def report(proof, builds):
    rows, models = proof["records"], proof["models"]
    print(HERE.name, SHA, "builds", builds)
    print("descriptor methods", proof["descriptor_methods"], "tail jumps", proof["thunks"])
    print("matches", len(rows), "bytes", sum(r["end"]-r["start"] for r in rows), "relocation",
          sum(4*len(models[r["model"]]["fields"]) for r in rows),
          "raw equal", sum(r["raw_equal"] for r in rows))
    groups = Counter((models[r["model"]]["kind"], models[r["model"]]["origin"], r["end"]-r["start"])
                     for r in rows)
    for (kind, origin, length), n in sorted(groups.items()):
        print(f"  {kind:8} {length:5} B x {n:3}  {origin}")
    print("reached only by a call", sum(not r["receivers"] for r in rows))
    print("fits more than one layout", [hex(r["start"]) for r in rows if len(r["fits"]) > 1])
    print("behind a tail jump, not matched", [(hex(s), n) for s, n in proof["unmatched"]])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs="*", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    records, bodies = HERE / "records.json", HERE / "bodies.bin"
    if args.builds:
        sets = [(all_models(b), thunk_model(b / "thunk.o")) for b in args.builds]
        require(all(s == sets[0] for s in sets), "object drift")
        models, thunk = sets[0]
    else:
        retained = json.loads(records.read_bytes())["models"]
        models, thunk = retained[:-1], retained[-1]
    proof = json.loads(json.dumps(replay(models, thunk, sibling_rows()), sort_keys=True))
    if args.write:
        require(len({b.resolve() for b in args.builds}) == 2, "two builds required")
        records.write_text(json.dumps(proof, separators=(",", ":"), sort_keys=True) + "\n")
        bodies.write_bytes(image_of(proof["models"]))
    require(json.loads(records.read_bytes()) == proof
            and bodies.read_bytes() == image_of(proof["models"]), "packet drift")
    report(proof, len(args.builds))


if __name__ in ("__main__",):
    main()
