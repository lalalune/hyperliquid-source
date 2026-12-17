"""Static #115 owner tree evidence. Run from repository root with Python 3."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("requires assertions")
target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with target.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    frames = elf.get_section_by_name(".eh_frame")
    for start, fde in [(0x2af7150, 0x117caa8), (0x2af6580, 0x117ca54),
                       (0x24b7700, 0x1116f9c), (0x451d9a0, 0x12a9fcc),
                       (0x3dc9ec0, 0x126d938), (0x37c8560, 0x121407c)]:
        def frame(va):
            assert 0 <= va - frames["sh_addr"] < frames["sh_size"] - 25
            stream.seek(va - frames["sh_addr"] + frames["sh_offset"])
            return stream.read(25)

        length, back, rel, size = unpack_from("<IIiI", frame(fde))
        cie = frame(fde + 4 - back)
        assert cie[4:14] == b"\0\0\0\0\x01zPLR\0" and cie[24] == 0x1b
        assert length >= 12 and fde + 8 + rel == start
        offset = start - text["sh_addr"]
        assert 0 <= offset <= text["sh_size"] - size
        stream.seek(text["sh_offset"] + offset)
        body = stream.read(size)
        ins = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in ins.values()) == size
        branches = [i for i in ins.values() if i.group(cs.CS_GRP_JUMP)
                    and i.operands[0].type == cs.CS_OP_IMM]
        assert all(i.operands[0].imm in ins for i in branches)
        print(f"FDE {fde:x} [{start:x},{start+size:x}) {size}B direct jumps={len(branches)}")
        code.update(ins)

for site, dest in [(0x2af7435, 0x2af6580), (0x2af6ff9, 0x24b7700),
                   (0x24b7832, 0x451d9a0), (0x451d9ea, 0x3dc9ec0),
                   (0x3dc9f23, 0x37c8560), (0x3dca103, 0x37c8560),
                   (0x24b789f, 0x22bd560)]:
    assert code[site].mnemonic == "call" and code[site].operands[0].imm == dest
    print(f"{site:x} call {dest:x}")


def layout(ins):
    stride = ins[0x37c872f].operands[2].imm
    base = ins[0x37c8736].operands[1].imm
    lo, hi = [ins[a].operands[1].mem.disp for a in (0x3dc9f44, 0x3dc9f3a)]
    assert (lo, hi) == tuple(ins[a].operands[1].mem.disp for a in (0x3dca124, 0x3dca11a))
    assert hi - lo == 16 and hi + 4 <= stride
    assert base + 11 * stride == ins[0x37c8729].operands[1].imm, "ordering array overlap/gap"
    return base + lo, stride


for site in [0x24b773b, 0x24b7745, 0x24b7748, 0x24b774a, 0x24b7756, 0x24b775d,
             0x24b775f, 0x24b7766, 0x24b7825, 0x3dc9ed7, 0x3dc9eda, 0x3dc9f3a,
             0x3dc9f44, 0x3dca11a, 0x3dca124, 0x37c8561, 0x37c8568, 0x37c856d,
             0x37c85d0, 0x37c8660, 0x37c866f, 0x37c8679, 0x37c8680, 0x37c8687,
             0x37c868b, 0x37c86c2, 0x37c8721, 0x37c8725, 0x37c8729, 0x37c872f,
             0x37c8733, 0x37c8736, 0x37c8746]:
    i = code[site]
    print(f"{site:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
first, step = layout(code)
bad = bytearray(code[0x37c872f].bytes)
bad[-1] ^= 1
try:
    layout({**code, 0x37c872f: next(md.disasm(bad, 0x37c872f))})
except AssertionError as e:
    assert str(e) == "ordering array overlap/gap"
    print("reject stride 89:", e)
else:
    raise AssertionError("bad stride accepted")

# Compile only independent Rust. Build a full leaf from decoded operands,
# with disjoint ordering keys and all 220 candidate bytes observable.
with tempfile.TemporaryDirectory(dir="work") as folder:
    tmp = Path(folder).resolve()
    leaf = bytearray([0xaa] * code[0x37c85d0].operands[1].mem.disp)
    leaf[:8] = bytes(8)
    count = code[0x37c8679].operands[1].mem.disp
    leaf[count:count + 2] = (11).to_bytes(2, "little")
    for n in range(11):
        pos = first + step * n
        leaf[pos:pos + 20] = bytes(range(n * 20, n * 20 + 20))
        leaf[0x3d0 + 20*n] = n
    (tmp / "leaf").write_bytes(leaf)
    tree = Path("src/node115-execution-history-selection/tree.rs").resolve()
    probe = tmp / "probe.rs"
    probe.write_text(f'#[path="{tree}"] mod tree;\n' + """
fn main() {
    let data = include_bytes!("leaf");
    let nodes = std::collections::BTreeMap::from([(1, &data[..])]);
    let rows = tree::owner_tree_candidates(&nodes, 1, 0, 11).unwrap();
    assert_eq!(rows.concat(), (0..220u8).collect::<Vec<_>>());
    let nodes = std::collections::BTreeMap::from([(1, &data[..data.len()-1])]);
    assert_eq!(tree::owner_tree_candidates(&nodes, 1, 0, 11),
               Err(tree::TreeError::InvalidImage));
}
""")
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Adead_code", str(probe),
                    "-o", str(tmp / "probe")], check=True)
    subprocess.run([tmp / "probe"], check=True)
    print(f"Rust leaf first={first:#x} stride={step} 220/220 bytes equal, truncated count rejected")
