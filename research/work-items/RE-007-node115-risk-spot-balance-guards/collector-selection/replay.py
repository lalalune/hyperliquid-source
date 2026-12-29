"""Read node #115 as data. Generate a Rust probe from decoded bucket operands."""
import sys
import subprocess
import tempfile
from pathlib import Path
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import Target, TARGET_SHA256

assert __debug__
t = Target()
start = 0x3bf4430
assert start + t.fde_extent(start) == 0x3bf48df
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-007", TARGET_SHA256, "Capstone", cs.__version__, "FDE 0x3bf4430..0x3bf48df")
ins = {}
for a, b in [(start, 0x3bf4683), (0x3bf46c1, 0x3bf46d2), (0x3bf481f, 0x3bf483c)]:
    for i in md.disasm(t.read(a, b-a), a):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        ins[i.address] = i
    assert i.address + i.size == b

def at(pc, op):
    i = ins[pc]
    assert i.mnemonic == op
    return i.operands[-1]

assert at(0x3bf467e, "call").imm == 0x3c6ddd0
assert at(0x3bf4837, "call").imm == 0x3bf4950
assert at(0x3bf4470, "jne").imm == 0x3bf450c
assert all(at(p, "jne").imm == 0x3bf46c1 for p in (0x3bf44ef, 0x3bf44fc))
assert at(0x3bf44bd, "imul").imm == 120
assert ins[0x3bf45a6].op_str == "rax, [rax + rax*4]"
assert 5 << at(0x3bf45aa, "shl").imm == 160
slots = [at(p, op).mem.disp // 8 for p, op in [
    (0x3bf446c, "cmp"), (0x3bf44c1, "mov"), (0x3bf44e8, "cmp"),
    (0x3bf45c3, "mov")]]
assert at(0x3bf45cf, "mov").mem.disp == slots[3]*8
errors = [at(p, "mov").imm for p in (0x3bf450c, 0x3bf46c1)]
tag = at(0x3bf45f3, "mov").imm
assert tag == at(0x3bf461d, "mov").imm
print("slots", slots, "errors", errors, "tag", tag)
crate = Path("src/node115-risk-spot-balance-guards")
with tempfile.TemporaryDirectory() as tmp:
    probe = Path(tmp)/"probe.rs"
    probe.write_text(f'''
#[path="{crate.resolve()}/src/caller_inputs.rs"] mod caller_inputs;
#[path="{crate.resolve()}/src/selection.rs"] mod selection;
use selection::collection_keys;
fn main() {{
    let [key, link, id, value] = {slots};
    let mut links = [[99; 15]; 3];
    let mut rows = [[88; 20]; 3];
    for i in 0..3 {{
        links[i][key] = i as u64;
        links[i][link] = 2-i as u64;
        rows[i][id] = i as u64;
        rows[i][value] = [0, 0x123456789abcdef0, u64::MAX][i];
    }}
    for n in 0..=3 {{
        for m in 0..=3 {{
            for x in 0..4usize {{
                for y in 0..4usize {{
                    let got = collection_keys(&links[..n], &rows[..m], x as u64, y as u64);
                    if x >= n {{ assert_eq!(got.unwrap_err(), {errors[0]}); }}
                    else if 2-x >= m || y >= m {{ assert_eq!(got.unwrap_err(), {errors[1]}); }}
                    else {{
                        let pair = got.unwrap();
                        for (j, k) in [2-x,y].into_iter().enumerate() {{
                            let mut user = [0; 20];
                            user[0] = {tag};
                            user[12..].copy_from_slice(&rows[k][value].to_be_bytes());
                            assert_eq!(pair.users[j], user);
                            assert_eq!(pair.tokens[j], rows[k][value] as usize);
                        }}
                    }}
                }}
            }}
        }}
    }}
}}
''', encoding="utf-8")
    for bad in (False, True):
        if bad:
            src = (crate/"src/selection.rs").read_text(encoding="utf-8")
            Path(tmp, "bad.rs").write_text(src.replace("row[3]", "row[4]"), encoding="utf-8")
            probe.write_text(probe.read_text(encoding="utf-8").replace(str(crate.resolve()/"src/selection.rs"), "bad.rs"), encoding="utf-8")
        binary = Path(tmp)/"probe"
        subprocess.run(["rustc", "--edition=2021", "-Adead_code", "-O", probe, "-o", binary], check=True)
        run = subprocess.run([binary], capture_output=True)
        if bad:
            assert run.returncode and b"assertion" in run.stderr
            print("wrong value offset +32 rejected")
        else:
            run.check_returncode()
            print("256 cases passed")
