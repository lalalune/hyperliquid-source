"""RE-005 #3907. Static #115 VecDeque caller placement, MIT."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-008-node115-vecdeque-entry-size-encode"
spec = importlib.util.spec_from_file_location("deque_probe", OLD / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
os.environ.update(CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="2")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def decode(body, start, response=False):
    ins = {i.address: i for i in md.disasm(body, start)}
    end = start + len(body)
    check(sum(i.size for i in ins.values()) == len(body), "decode")
    if response:
        # Follow just the tag-4 success path. The tag-3 arm has a jump table.
        pc = start
        while pc != 0x5aaa95f:
            i = ins[pc]
            if pc == 0x5aaa867:
                check(i.mnemonic == "jno" and i.operands[0].imm == 0x5aaa952, "deque arm")
                pc = i.operands[0].imm
            else:
                if i.group(CS_GRP_JUMP):
                    check(pc in (0x5aaa839, 0x5aaa83f, 0x5aaa85b), "fallthrough")
                pc += i.size
        return ins
    seen, todo = set(), [start]
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        check(pc in ins, "branch outside instruction boundaries")
        seen.add(pc)
        i = ins[pc]
        if i.group(CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret", "ud2"):
            todo.append(pc + i.size)
    check(all(i.mnemonic == "nop" for a, i in ins.items() if a not in seen), "unvisited code")
    return ins


def calls(ins):
    return {a: i.operands[0].imm for a, i in ins.items() if i.mnemonic == "call"}


def compile_object(ws):
    shutil.copytree(OLD / "harness", ws, ignore=shutil.ignore_patterns("fetch"))
    v.make_fork(ws / "z_forks/bincode-fork")
    env = dict(os.environ, CARGO_TARGET_DIR=str(ws / "target"))
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"):
        env.pop(key, None)
    subprocess.run(["cargo", "+1.95.0", "rustc", "-p", "vdq", "--offline", "--locked",
                    "--release", "-j2", "--", "-Csave-temps"], cwd=ws, env=env, check=True)
    elf = v.Elf((ws / "target/release/libvdq.so").read_bytes())
    name, addr, size = v.candidate(elf, v.TARGETS[1])
    baseline = (OLD / "bodies.bin").read_bytes()[340:]
    check(elf.read(addr, size) == baseline and size == 280, "registered build drift")
    for obj in (ws / "target/release/deps").glob("vdq.*.o"):
        with obj.open("rb") as stream:
            f = ELFFile(stream)
            sec = f.get_section_by_name(".text." + name)
            if sec is None:
                continue
            rela = f.get_section_by_name(".rela" + sec.name)
            symbols = f.get_section(rela["sh_link"])
            refs = []
            for r in rela.iter_relocations():
                sym = symbols.get_symbol(r["r_info_sym"])
                dest = sym.name or f.get_section(sym["st_shndx"]).name
                refs.append((r["r_offset"], r["r_info_type"], r["r_addend"], dest))
                print("ELF RELA", *refs[-1])
            check([x[:3] for x in refs] == [(40, 4, -4), (200, 4, -4)], "PLT32 fields")
            scalar, item = [x[-1] for x in refs]
            check("varint_encode_u64" in scalar and "wire..Item24" in item, "roles")
            print("ET_REL", sec.data().hex())
            return obj, sec.name, scalar, item, baseline
    raise ValueError("missing Rust object")


def link(ws, build, place, scalar_va, item_va):
    obj, section, scalar, item, _ = build
    script = ws / "place.ld"
    script.write_text(f"""
    SECTIONS {{
      .caller : {{ *({section}) }}
      .probe : {{ *({item}) }}
      /DISCARD/ : {{ *(*) }}
    }}
    """)
    subprocess.run(["ld", "-r", "-T", script, "-o", "pair.o", obj], cwd=ws, check=True)
    subprocess.run(["objcopy", "--strip-unneeded", "pair.o", "caller.o"], cwd=ws, check=True)
    script.write_text(f"""
    {scalar} = {scalar_va:#x};
    SECTIONS {{
      .caller {place:#x} : {{ *(.caller) }}
      .probe {item_va:#x} : {{ *(.probe) }}
    }}
    """)
    subprocess.run(["ld", "-T", script, "-o", "comparison.elf", "caller.o"], cwd=ws, check=True)
    with (ws / "comparison.elf").open("rb") as stream:
        sec = ELFFile(stream).get_section_by_name(".caller")
        check(sec["sh_addr"] == place, "ld layout")
        return sec.data()


def main(ws):
    child = ROOT / "src/node115-octet-record-encoder/scalar/lib.rs"
    check(child.read_bytes() == (ROOT / "src/node115-varint-buffer-writer/src/lib.rs").read_bytes(),
          "scalar sources diverged")
    print("scalar source", v.sha(child.read_bytes()))
    rust = ["rustc", "+1.95.0", "--edition=2024"]
    lib = ws.parent / "libscalar.rlib"
    tests = ws.parent / "scalar-tests"
    subprocess.run(rust + ["--crate-type=rlib", "--crate-name=node115_octet_varint_buffer_writer",
                           child, "-o", lib], check=True)
    subprocess.run(rust + ["--test", ROOT / "src/node115-varint-buffer-writer/tests/target_behavior_115.rs",
                           "--extern", f"node115_varint_buffer_writer={lib}", "-o", tests], check=True)
    result = subprocess.check_output([tests, "--test-threads=1"], text=True)
    check("3 passed" in result, "child tests")
    print(*[line for line in result.splitlines() if line.startswith("test ") and line.endswith("ok")], sep="\n")
    build = compile_object(ws)
    target = v.Elf((ROOT / "artifacts/node/115/hl-node").read_bytes())
    check(v.sha(target.data) == v.SHA, "digest")
    print("node115", v.SHA)
    ends = {x["start"]: x["end"] for x in v.eh_frame_records(target.data)[1]}
    rows = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]

    def peer(fragment, response=False):
        row, = [r for r in rows if fragment in r["label"] and r["raw_equal"]]
        a = row["start"]
        check(ends[a] == row["end"], "peer extent")
        data = target.read(a, ends[a] - a)
        check(v.sha(data) == row["target_body_sha256"], "peer hash")
        print("peer", row["id"], hex(a), len(data), v.sha(data))
        return a, calls(decode(data, a, response))

    scalar, _ = peer("varint_encode_u64::<VecWriter> (CGU 2 ThinLTO internalized LE")
    item, inner = peer("<(NodeIp, PeerInfo) as bincode_fork::Encode>::encode (VecWriter")
    _, outer = peer("<&GossipRpcResponse as bincode_fork::Encode>::encode (VecWriter", True)
    record = 0x59681d0
    rc = calls(decode(target.read(record, ends[record] - record), record))
    check(list(rc.values()).count(scalar) == 8 and inner[0x5aaa6a6] == scalar, "scalar peers")
    start = outer[0x5aaa95f]
    check(ends[start] - start == len(build[-1]) == 280, "caller extent")
    print("parent edge", hex(start), "record scalar calls 8, element scalar edge", hex(inner[0x5aaa6a6]))
    placed = link(ws, build, start, scalar, item)
    print("linked", placed.hex())
    actual = target.read(start, 280)
    diff = [i for i, (x, y) in enumerate(zip(build[-1], actual)) if x != y]
    print("baseline differences", diff)
    check(len(diff) == 6 and set(diff) <= set(range(40,44)) | set(range(200,204)), "baseline")
    ins = decode(actual, start)
    check(calls(ins) == {start+39: scalar, start+199: item}, "call graph")
    check(placed == actual, "unmasked comparison")
    print("raw 274 -> 280/280", len(ins), "instructions", v.sha(placed))
    for label, bad in [("wrong writer", link(ws, build, start, 0x5822b90, item)),
                       ("wrong element", link(ws, build, start, scalar, item + 16))]:
        check(bad != actual, label)
        print("rejected", label, [i for i, (x,y) in enumerate(zip(bad,actual)) if x != y])
    corrupt = bytearray(actual)
    branch = 44 + ins[start+44].size
    check(ins[start+branch].mnemonic == "jne", "length error edge")
    corrupt[branch+1] = 1
    try:
        decode(bytes(corrupt), start)
    except ValueError as exc:
        check(str(exc) == "branch outside instruction boundaries", exc)
        print("rejected corrupt success branch", exc)
    else:
        raise ValueError("accepted corrupt branch")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        main(Path(tmp) / "harness")
