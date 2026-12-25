"""Build a typed map caller from a clean deposit-amount workspace."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

from measure import (ELFFile, Image, ROOT, STEP, VEC, c, decode, digest, io, measure,
                     reject, relocs, require, size, v, validate)

HERE = Path(__file__).resolve().parent
CTOR = 0x3bcc440


def replace(path, old, new):
    data = path.read_text()
    require(data.count(old) == 1, old)
    path.write_text(data.replace(old, new))


def build(out):
    src = out/"with-collector"
    shutil.copytree(out/"src", src)
    root = src/"bin/src"
    # The only unsafe block allowed is the first-slot initialization in gather.
    replace(root/"main.rs", "#![forbid(unsafe_code)]", "#![deny(unsafe_code)]")
    vault = root/"vault.rs"
    replace(vault, "self.followers.iter().map(|(user, follower)| (*user, follower.share * before)).collect();",
            "L1Map::from_follower(Scaled(self.followers.iter(), &before));")
    replace(vault, "pub fn anchor() {", "pub fn anchor() {\n    black_box(gather as *const ());")
    code = (HERE/"snapshot.rs").read_text()
    scaled = code[code.index("struct Scaled"):code.index("#[inline(never)]\nfn advance")]
    scaled += code[code.index("#[inline(always)]\nfn append"):]
    scaled = scaled.replace("Account", "User").replace("State", "FollowerState")
    with vault.open("a") as f:
        f.write("\nuse l1_map::Iter;\n")
        f.write(scaled.replace("#[inline(never)]\nfn gather",
                               "#[allow(unsafe_code)]\n#[inline(never)]\nfn gather"))
    hybrid = root/"vault/l1_map.rs"
    data = hybrid.read_text()
    start = data.index("        hl_i3925_dep_base::sort_amounts")
    with hybrid.open("a") as f:
        f.write("""
impl L1Map<[u8; 20], f64> {
    #[inline(never)]
    pub(super) fn from_follower<'a, I: IntoIterator<IntoIter = super::Scaled<'a>>>(it: I) -> Self {
        let mut rows = super::gather(it.into_iter());
""")
        f.write(data[start:data.index("#[cfg(test)]", start)])
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j4",
                    "--target-dir", out, "--manifest-path", src/"bin/Cargo.toml", "--config",
                    "profile.release.package.hl_i3925_dep_base.codegen-units=6", "--",
                    "-Clink-arg=-Wl,--emit-relocs", "-Ccodegen-units=5"], check=True)
    shutil.copyfile(out/"release/hl_i3925_dep_bin", out/"joined")


def linked(first, second):
    binary = Path("artifacts/node/115/hl-node").read_bytes()
    require(digest(binary) == v.SHA and first.resolve() != second.resolve(), "inputs")
    data = (first/"joined").read_bytes()
    require(data == (second/"joined").read_bytes(), "build disagreement")
    node, probe = Image(binary, True), Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), "text")
    collector = measure(node, data, False, padding=0)
    root, = [p for p, (s, _) in probe.symbols.items() if s.endswith("11add_deposit")]
    calls = decode(probe, root)[1]
    require(len(calls) == 19 and size(probe, root) == 2341, "deposit caller")
    start = calls[3][1]
    for i, target, role in [(3, CTOR, "13from_follower"), (11, STEP, "9tree_next")]:
        off, dest = calls[i]
        require(decode(node, ROOT)[1][i][1] == target and probe.symbols[dest][0].endswith(role)
                and probe.read(root+off-1, 1) == b"\xe8", "caller edge")
        c.pc_rela(text, syms, root+off, dest-root-off-4, 4)
    require(calls[11][1] == collector["fields"][0]["probe_va"], "shared tree step")
    require(size(node, CTOR) == size(probe, start) == probe.symbols[start][1] == 354, "map extent")
    x, y = node.read(CTOR, 354), probe.read(start, 354)
    target_calls, source_calls = decode(node, CTOR)[1], decode(probe, start)[1]
    offsets = [o for o, _ in target_calls]
    require(offsets == [o for o, _ in source_calls] ==
            sorted(k-start for k in text if start <= k < start+354), "map offsets")
    roles = {VEC: "6gather", 0x3d99730: "8dedup_by", 0x3883480: "BTreeMap",
             0x4563a70: "9shrink_to", 0x436e0a0: "insertion_sort_shift_left"}
    fields = []
    links = {f["target_va"]: f["probe_va"] for f in collector["fields"]}
    for (o, dst), (_, src) in zip(target_calls, source_calls, strict=True):
        require(links.setdefault(dst, src) == src, "shared call")
        kind, add, idx = text[start+o]
        sym = syms.get_symbol(idx)
        if dst in roles:
            c.pc_rela(text, syms, start+o, src-start-o-4, 4)
            name, n = probe.symbols[src]
            require(roles[dst] in name and size(probe, src) == n, "map helper")
            row = dict(type=kind, addend=add, width=4, symbol=sym.name,
                       callee=name, probe_va=src, target_va=dst, target_size=size(node, dst), probe_size=n)
        elif dst == 0x64e92d8:
            fn = int(probe.dynamic[src], 16)
            require((kind, add) == (9, -4) and sym["st_value"] == fn and
                    "driftsort_main" in probe.symbols[fn][0] and
                    int(node.dynamic[dst], 16) == 0x36f5260, "vector sort")
            row = dict(type=kind, addend=add, width=4, symbol=sym.name,
                       probe_va=src, target_va=dst, function=fn)
        else:
            require(dst in (c.FREE, c.RESUME), "cleanup")
            row = c.field(node, probe, text, syms, links, start+o, dst, src)
        fields.append(dict(offset=o, **row))
    require(links[VEC] == collector["probe"]["start"], "collector edge")
    metrics = validate(y, x, start, CTOR, fields)
    for i in range(len(y)):
        bad = bytearray(y)
        bad[i] ^= 1
        reject(validate, bad, x, start, CTOR, fields)
    left, right = node.extract(CTOR, 354, fields), probe.extract(start, 354, fields)
    for key in ("common", "frame", "table"):
        l, r = [c.checked(item, key, bytes.fromhex(item[key])) for item in (left, right)]
        require(l == r, "map unwind")
    for u, o in zip(left["edges"], right["edges"], strict=True):
        require(links[u["destination"]] == o["destination"], "map protected edge")
    return dict(target_sha256=v.SHA, linked=digest(data), caller=root, calls=calls,
                constructor=dict(node=left, probe=right, node_bytes=x.hex(), probe_bytes=y.hex(),
                                 fields=fields, metrics=metrics), collector=collector)


if __name__ == "__main__":
    if sys.argv[1] == "--build":
        for path in sys.argv[2:]:
            build(Path(path))
    else:
        print(json.dumps(linked(*map(Path, sys.argv[1:])), indent=2))
