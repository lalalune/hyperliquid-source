"""Resolve the standard-library TCP address methods."""
from hashlib import sha256
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess

from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


def checked(path, expected):
    data = path.read_bytes()
    require(digest(data) == expected, str(path))
    return data


def apply(raw, va, fields):
    image = bytearray(raw)
    for p, k, _, dst, add in fields:
        require(not any(image[p:p+4]), "operand")
        struct.pack_into("<i", image, p, dst+add-va-p)
    return bytes(image)


def pc(code, va, p):
    return va+p+4+struct.unpack_from("<i", code, p)[0]


BASE = "research/work-items/"
TLS = BASE+"RE-002-node115-rust-tls-runtime-census/"
PEER = BASE+"RE-002-i3929-sysroot-peer-relocations/"
PINS = {
    TLS+"bodies.bin": "f57fe8e3333867a792fe5666d5bb345e4fa867e9fdcbfb8c084fbf728375e5dc",
    TLS+"census.json": "ccda589f038e871131cd0f7f37080eefa53fd8a476fd876477ec6aea4c50b1d9",
    PEER+"placed.bin": "726a67be4bd60ad5f189a067fea384d4afcb0c18f06b0328f5a7bff3e14311e3",
    PEER+"comparison.json": "a28d8e8225c223c0c84f83a40906ad17836644bc1e657a8603c4d4689a9efda0",
    PEER+"rejected.bin": "ab58ec3f9e63de7d8a7cda078d1256165b9ee7bb05e83c6b56da9344a3358b0d",
}
WINDOWS = "96dfe3606ca62ea4962b784e4812200adeb31e4777ca4884f72d1f2d759c8229"


def rebuild(args):
    node = ROOT/"artifacts/node/115/hl-node"
    data = checked(node, TARGET)
    elf = ELFFile(io.BytesIO(data))
    text, eh = [elf.get_section_by_name(n) for n in (".text", ".eh_frame")]
    base = text["sh_addr"]-text["sh_offset"]
    frames = {}
    pattern = re.compile(rb"^([a-f0-9]+) +[a-f0-9]+ +[a-f0-9]+ FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)")
    with subprocess.Popen(["readelf", "--debug-dump=frames", node], stdout=subprocess.PIPE) as child:
        for line in child.stdout:
            found = pattern.search(line)
            if not found:
                continue
            offset, a, b = (int(x, 16) for x in found.groups())
            if text["sh_addr"] <= a < b <= text["sh_addr"]+text["sh_size"]:
                require(a not in frames, "duplicate FDE")
                frames[a] = b, eh["sh_offset"]+offset
        require(child.wait() == 0, "readelf")

    def read(addr):
        return data[addr-base:frames[addr][0]-base]

    ledger = json.loads(checked(args.registry, WINDOWS))
    old = {r["start"]: r for r in ledger["windows"] if r["target"] == "node115"}
    files = {}
    for key, value in PINS.items():
        blob = checked(args.input_root/key, value)
        files[key] = json.loads(blob) if key.endswith(".json") else bytes.fromhex(blob.decode()) if key.endswith(".hex") else blob

    def payload(src, n):
        raw = files[src["path"]][src["offset"]:src["offset"]+n]
        require(len(raw) == n and digest(raw) == src["body_sha256"], "prior source")
        return raw

    def lookup(ref):
        obj = files[ref["path"]]
        for key in ref["pointer"]:
            obj = obj[key]
        return obj

    syms = elf.get_section_by_name(".dynsym")
    dynamic, got = {}, {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            dynamic[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6:
            key = syms.get_symbol(r["r_info_sym"]).name
            got.setdefault(key, []).append(r["r_offset"])
    ro = elf.get_section_by_name(".rodata")
    start, literals = ro["sh_addr"], ro.data()


    local, peer = 0x5c8b650, 0x5c8b7a0
    held = {local, peer}
    def ref(u, p):
        require(u not in held, "held-out source")
        return pc(read(u), u, p)

    def exact(u):
        require(u not in held and digest(read(u)) == old[u]["target_body_sha256"]
                == old[u]["source"]["body_sha256"], "helper "+hex(u))
        return u

    def relative(addr):
        exact(addr)
        hit, = [p for p, v in dynamic.items() if v == addr]
        return hit


    archive = "libstd-d1237ef7159db0a2.rlib"
    member = "std-d1237ef7159db0a2.std.e28293b1aa0f68bd-cgu.0.rcgu.o"
    libdir = subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip()
    path = Path(libdir)/archive
    library = checked(path, "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95")
    blob = subprocess.check_output(["ar", "p", path, member])
    require(digest(blob) == "ed7c4fbd4b8f6874e87861bbd8c887d53a71384bad51eb78e2e0bc157ff9e87b",
            "std archive member")
    obj = ELFFile(io.BytesIO(blob))

    def method(index):
        text = obj.get_section(index)
        relocations = obj.get_section(index+1)
        require(relocations["sh_info"] == index and text.name.startswith(".text."), "method")
        syms = obj.get_section(relocations["sh_link"])
        refs = []
        for rel in relocations.iter_relocations():
            sym = syms.get_symbol(rel["r_info_sym"])
            name = sym.name or obj.get_section(sym["st_shndx"]).name
            refs.append([rel["r_offset"], rel["r_info_type"], name, rel["r_addend"]])
        return text, refs

    require("AddrIncoming8from_std" in old[0x2e6b8b0]["label"] and
            ref(0x2e6b8b0, 185) == ref(0x2e6ba40, 1657) == local, "local references")
    require("peer_addr" in old[0x4784e20]["label"] and
            ref(0x4784e20, 23) == ref(0x1708b50, 49) == peer, "peer references")
    other = 0x5ca9f00
    data_refs = [ref(other, p) for p in (39, 264, 271, 289, 296)]
    invalid, four, four_site, six, six_site = data_refs
    panic = relative(0x1680e60)
    require(data[dynamic[invalid]:dynamic[invalid]+16] == b"invalid argument", "invalid argument")
    require(dynamic[four_site] == dynamic[six_site], "location paths")
    for site, line in [(four_site, 195), (six_site, 201)]:
        require(struct.unpack_from("<QII", data, site-8192+8) == (96, line, 13), "source location")

    def imported(name):
        address, = got[name]
        return address

    options = {}
    for group in ([imported("getsockname"), imported("getpeername"), imported("__errno_location"), panic],
                  [invalid, four_site, six_site], [four, six]):
        for target in group:
            options[target] = group
    witnesses = dict(archive=archive, archive_sha256=digest(library), member=member,
                     member_sha256=digest(blob), other=other, data_refs=data_refs)
    packed, records, alternatives = bytearray(), [], []
    for va, index, shim, target_index, libc in [(local, 238, 603, 992, "getsockname"),
                                               (peer, 239, 636, 994, "getpeername")]:
        row = old[va]
        end, fde = frames[va]
        orig = files[TLS+"census.json"]["records"][index]
        source_row = row["prior_candidate"] if va == peer else row
        raw = payload(source_row["source"], end-va)
        method_text, object_refs = method(target_index)
        shim_text, calls = method(shim)
        require(calls == [[12, 4, method_text.name, -4]] and method_text.data() == raw,
                "public method entry")
        require(digest(raw) == orig["source_body_sha256"] and orig["start"] == va and orig["end"] == end,
                "old source")
        require(lookup(source_row["relocations"]) == orig["relocations"], "census")
        require([x[2] for x in object_refs[:2]] == [libc, "__errno_location"], "named imports")
        require(object_refs[5][2] == object_refs[8][2] and object_refs[5][2].endswith("9panicking5panic"),
                "core panic")
        for origin, target in [(3, four), (6, six)]:
            text = obj.get_section_by_name(object_refs[origin][2]).data()
            require(data[target:target+len(text)] == text and len(text) in (52, 53), "assertion")
        roles = [imported(libc), imported("__errno_location"), invalid, four, four_site, panic,
                 six, six_site, panic]
        fields = []
        for ref, (p, k, name, a), destination in zip(orig["relocations"], object_refs, roles, strict=True):
            require((ref["offset"], ref["kind"], ref["addend"]) == (p, k, a), "object field")
            fields.append([p, k, name, destination, a])
        prior = payload(row["source"], end-va)
        placed = [] if va == local else fields[1:]
        require(apply(raw, va, placed) == prior, "all earlier placements")
        if va == peer:
            earlier = files[PEER+"comparison.json"]["records"][467]
            require(earlier["id"] == row["id"] and earlier["source_body_sha256"] == digest(prior)
                    and earlier["peer"] == local and earlier["relocations"] == lookup(row["relocations"])
                    == orig["relocations"][:1], "sysroot peer history")
            rejected = [r.copy() for r in fields]
            rejected[0][3] = imported("getsockname")
            trial = apply(raw, va, rejected)
            offset = earlier["rejected_offset"]
            require([x[3] for x in rejected] == earlier["destinations"] and
                    trial == files[PEER+"rejected.bin"][offset:offset+len(raw)] and
                    digest(trial) == earlier["trial_sha256"], "original rejection")
            witnesses["rejected"] = dict(sha256=digest(trial), source_offset=offset, wrong_import="getsockname")
        image = apply(raw, va, fields)
        target = read(va)
        require(image == target, "unmasked "+hex(va))
        controls = []
        for i, (p, k, _, dest, a) in enumerate(fields):
            trial = [r.copy() for r in fields]
            trial[i][3] += 8
            wrong = apply(raw, va, trial)
            require(wrong != target, "shift")
            controls.append([p, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
            for other in options.get(dest, []):
                if other == dest:
                    continue
                trial[i][3] = other
                wrong = apply(raw, va, trial)
                require(wrong != target, "alternate")
                alternatives.append([va, p, other, digest(wrong), sum(x != y for x, y in zip(wrong, image))])
        build = dict(fields=fields, symbol=method_text.name[6:], controls=controls, control_offset=controls[0][0],
                     control_sha256=controls[0][1], source=source_row["source"], relocations=source_row["relocations"],
                     caller=shim_text.name[6:], section_index=target_index, wrapper_index=shim)
        item = dict(start=va, end=end, length=len(raw), fde=fde, builds=[build], sha256=digest(image),
                    offset=len(packed), unlinked_sha256=digest(raw), status="upgrade",
                    before_raw_equal_bytes=sum(a == b for a, b in zip(raw, image)),
                    previous_equal_bytes=sum(a == b for a, b in zip(prior, image)),
                    prior_sha256=digest(prior), id=row["id"], component=row["component"],
                    dependency=row["dependency"], prior_fields=placed, prior_source=row["source"],
                    prior_label=row["label"])
        records.append(item)
        packed.extend(image)
    report = dict(target_sha256=TARGET, registry_sha256=WINDOWS, pins=PINS, records=records,
                  witnesses=witnesses, alternatives=alternatives, code_bytes=len(packed), code_sha256=digest(packed))
    return {"linked-code.bin": packed,
            "linked-comparison.json": (json.dumps(report, separators=(",", ":"))+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--registry", type=Path, required=True)
    parser.add_argument("--input-root", type=Path, default=Path("."))
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for path, content in rebuild(args).items():
        if args.output_dir:
            (args.output_dir/path).write_bytes(content)
        else:
            require((HERE/path).read_bytes() == content, "changed "+path)
        print(digest(content), path)
