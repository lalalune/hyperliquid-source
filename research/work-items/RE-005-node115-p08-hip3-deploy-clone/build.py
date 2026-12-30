"""RE-005 node 115: derived Clone of Hip3DeployAction, the local instance 0x5201f30..0x52037d0 (6,304 B).

build.py --build     copy the harness of RE-005-node115-action-clone-local into TMPDIR, point its relative vendor paths
                     at this checkout, apply harness.patch, cargo +1.95.0 build --release --offline --locked with
                     RUSTFLAGS -C save-temps, and write the post-ThinLTO body of the Hip3DeployAction::clone instance
                     nearest in length to the target to bodies.bin / bodies.json.
build.py --compare   disassemble bodies.bin and the #115 extent with capstone, mask every number in the operands, and
                     write compare.json (instruction counts, equal count, the differing hunks).
build.py --register  compare, then write the extent-mismatch window to the shard.
Static only: the captured node binary is read, never executed.
"""
import argparse, difflib, glob, hashlib, io, json, os, re, shutil, subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-005-node115-action-clone-local/harness"
ELF = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x5201F30, 0x52037D0
SHARD = ROOT / "research/byte-windows/rust-core-p08-hip3-deploy-clone.json"
REL = "research/work-items/RE-005-node115-p08-hip3-deploy-clone"
SYMBOL = "Hip3DeployAction$u20$as$u20$core..clone..Clone$GT$5clone"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def functions(obj):
    from elftools.elf.elffile import ELFFile
    out = []
    with open(obj, "rb") as f:
        e = ELFFile(f)
        for s in e.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and SYMBOL in s.name and s["st_size"]:
                data = e.get_section(s["st_shndx"]).data()[s["st_value"]:s["st_value"] + s["st_size"]]
                out.append((s.name, data))
    return out


def build():
    tmp = Path(os.environ.get("TMPDIR", "/tmp")).resolve() / "p08-hip3-deploy-clone"
    shutil.rmtree(tmp, ignore_errors=True)
    shutil.copytree(BASE, tmp / "harness")
    h = tmp / "harness"
    for toml, depth in ((h / "Cargo.toml", 4), (h / "action_traits_crate/Cargo.toml", 5)):
        t = toml.read_text(encoding="utf-8").replace("../" * depth, str(ROOT) + "/")
        t = t.replace("\"../../RE-012", "\"" + str(ROOT) + "/research/work-items/RE-012")
        toml.write_text(t, encoding="utf-8")
    subprocess.run(["patch", "-p1", "-s", "-i", str(HERE / "harness.patch")], cwd=h, check=True)
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(tmp / "target"), RUSTFLAGS="-C save-temps")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"], cwd=h, env=env, check=True)
    found = []
    for o in sorted(glob.glob(str(tmp / "target/release/deps/wave7_action_traits-*.wave7_action_traits.*-cgu.*.rcgu.o"))):
        for name, data in functions(o):
            found.append((abs(len(data) - (END - START)), Path(o).name.split(".")[-3], name, data))
    for d, cgu, name, data in sorted(found):
        print("instance", cgu, len(data), "bytes")
    d, cgu, name, data = sorted(found)[0]
    (HERE / "bodies.bin").write_bytes(data)
    rustc = subprocess.run(["rustc", "+1.95.0", "-V"], capture_output=True, text=True).stdout.strip()
    meta = dict(rustc=rustc, symbol=name, unit=cgu, length=len(data), body_sha256=sha(data),
                instances=sorted([dict(unit=c, length=len(x)) for _, c, _, x in found], key=lambda r: r["unit"]),
                recipe="harness of RE-005-node115-action-clone-local + harness.patch; cargo +1.95.0 build --release "
                       "--offline --locked (bin, tikv-jemallocator, thin LTO, overflow checks, opt-level 3, "
                       "codegen-units 2), RUSTFLAGS -C save-temps; post-ThinLTO object of the bin crate")
    (HERE / "bodies.json").write_text(json.dumps(meta, indent=1) + chr(10), encoding="utf-8")
    shutil.rmtree(tmp, ignore_errors=True)
    print("body", cgu, len(data), sha(data))


def norm(code, addr):
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = []
    for i in md.disasm(code, addr):
        ops = re.sub(r"0x[0-9a-f]+|\b[0-9]+\b", "N", i.op_str)
        out.append((i.mnemonic + " " + re.sub(r" [+-] N\b", "", ops)).strip())
    return out


def compare():
    from elftools.elf.elffile import ELFFile
    img = ELF.read_bytes()
    assert sha(img) == SHA
    text = ELFFile(io.BytesIO(img)).get_section_by_name(".text")
    off = START - text["sh_addr"] + text["sh_offset"]
    target = img[off:off + END - START]
    body = (HERE / "bodies.bin").read_bytes()
    a, b = norm(body, 0), norm(target, START)
    ops = difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes()
    hunks = [dict(op=op, build=a[i1:i2], node=b[j1:j2], build_index=i1, node_index=j1)
             for op, i1, i2, j1, j2 in ops if op != "equal"]
    equal = sum(i2 - i1 for op, i1, i2, j1, j2 in ops if op == "equal")
    res = dict(target=dict(start=hex(START), end=hex(END), bytes=END - START, sha256=sha(target), instructions=len(b)),
               build=dict(bytes=len(body), sha256=sha(body), instructions=len(a)),
               equal_masked_instructions=equal, hunks=hunks,
               masking="capstone x86-64 Intel syntax; every number in the operands replaced by N, then every + N / - N displacement dropped (a relocation field is zero in the object)")
    (HERE / "compare.json").write_text(json.dumps(res, indent=1) + chr(10), encoding="utf-8")
    print("target", len(b), "instructions", END - START, "B; build", len(a), "instructions", len(body), "B; equal", equal,
          "hunks", len(hunks))
    for h in hunks:
        print(" ", h["op"], "build", h["build"], "node", h["node"])
    return res, target


def register():
    res, target = compare()
    body = (HERE / "bodies.bin").read_bytes()
    w = dict(
        id="node115-p08-hip3-deploy-clone-5201f30", target="node115", component="action-wire",
        label="<Hip3DeployAction as Clone>::clone, local instance called by the local Action::clone 0x51f5970 (arm 0xca, "
              "0xa0-byte payload); unmatched same-extent candidate, unequal extent: build %d B vs %d B, %d of %d "
              "instructions equal with operands masked; the one difference is the capacity test of the "
              "SetPerpAnnotation display_name cleanup (#115 lea/test/je, build test/jle) [layout-equivalent stand-in: "
              "SetSubDeployerInput as {key: (bool, variant), user}]"
              % (len(body), END - START, res["equal_masked_instructions"], res["target"]["instructions"]),
        start=START, end=END, target_body_sha256=sha(target), comparison_mode="extent-mismatch",
        boundary_basis="Complete #115 .eh_frame FDE 0x5201f30..0x52037d0 vs whole rustc 1.95.0 STT_FUNC from a "
                       "post-ThinLTO harness object (codegen-units 2), unequal lengths",
        source_kind="first-party clean-room rebuild (layout-equivalent harness)",
        evidence=REL + "/compare.json",
        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=0, length=len(body), body_sha256=sha(body)))
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=[w]), separators=(",", ":")) + chr(10), encoding="utf-8")
    print("registered", w["id"])


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--build", action="store_true")
    p.add_argument("--compare", action="store_true")
    p.add_argument("--register", action="store_true")
    a = p.parse_args()
    if a.build:
        build()
    if a.register:
        register()
    elif a.compare:
        compare()
