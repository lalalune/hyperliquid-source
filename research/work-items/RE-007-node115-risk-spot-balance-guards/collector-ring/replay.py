"""Decode the ring branch and check source-built Rust with the observed row layout."""
import sys
from pathlib import Path
import subprocess
import tempfile
import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import Target, TARGET_SHA256

if not __debug__:
    raise RuntimeError("assertions required")
t = Target()
assert 0x3bf4430 + t.fde_extent(0x3bf4430) == 0x3bf48df
print("RE-007 #115", TARGET_SHA256, "Capstone", cs.__version__, "FDE 0x3bf4430..0x3bf48df")
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
for i in md.disasm(t.read(0x3bf467e, 0x3bf48ac-0x3bf467e), 0x3bf467e):
    code[i.address] = i
    print(hex(i.address), i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip())
assert i.address + i.size == 0x3bf48ac
for pc, op, dest in [(0x3bf467e, "call", 0x3c6ddd0), (0x3bf4694, "jne", 0x3bf46e7),
                     (0x3bf47db, "je", 0x3bf481f), (0x3bf47e7, "jb", 0x3bf47fd),
                     (0x3bf4837, "call", 0x3bf4950), (0x3bf4841, "jne", 0x3bf4873)]:
    assert (code[pc].mnemonic, code[pc].operands[0].imm) == (op, dest)
assert code[0x3bf4816].mnemonic == "cmovb"
assert code[0x3bf4834].op_str == "r8, r15"
assert code[0x3bf481f].op_str == "rcx, qword ptr [rsp + 0x78]"
assert code[0x3bf4829].op_str == "rdx, [rsp + 0x9c]"
assert code[0x3bf4843].op_str == "eax, byte ptr [rsp + 0x31]"
stride, base, field = [code[a].operands[1].mem.disp for a in (0x3bf47c0,0x3bf47c9,0x3bf47dd)]
assert (stride,base,field) == (40,24,8)
print("stride, field offset", stride, base+field)
src = Path("src/node115-risk-spot-balance-guards/src").resolve()
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    probe = path/"probe.rs"
    probe.write_text(f'''
#[path="{src}/caller_inputs.rs"] mod caller_inputs;
mod selection;
use std::collections::VecDeque;
fn main() {{
    let mut count = 0;
    for head in 0..8 {{
        for len in 0..=8 {{
            for failure in [None, Some(0x14u8), Some(0xf3)] {{
                let mut rows = VecDeque::with_capacity(8);
                for _ in 0..head {{ rows.push_back([99u64; {stride//8}]); rows.pop_front(); }}
                let mut sum = 0u128;
                let mut carries = 0;
                for j in 0..len {{
                    let mut row = [99u64; {stride//8}];
                    let v = [1,0,u64::MAX,0,1,2,0,3][j];
                    row[{(base+field)//8}] = v;
                    rows.push_back(row);
                    sum += v as u128;
                    if sum > u64::MAX as u128 {{ carries += 1; sum = u64::MAX as u128; }}
                }}
                let expected = rows.clone();
                let mut reports = vec![];
                let mut calls = 0;
                let got = selection::guarded_ring(&[[0;15]], &[[0;20]], 0, 0,
                    |_| rows, |kind| reports.push(kind), |_, _, wei| {{
                        calls += 1;
                        assert_eq!(wei, sum as u64);
                        failure.map_or(Ok(123), Err)
                    }});
                assert_eq!(calls, 1);
                assert_eq!(reports, vec![0; carries]);
                assert_eq!(got, failure.map_or(Ok(expected), Err));
                count += 1;
            }}
        }}
    }}
    assert_eq!(count, 216);
}}
''', encoding="utf-8")
    original = (src/"selection.rs").read_text(encoding="utf-8")
    for label, source in [("original",original), ("wrong field", original.replace("row[4]", "row[3]")),
                          ("lost error", original.replace("guard(&keys.users[1], token, wei)?;", "let _ = guard(&keys.users[1], token, wei);"))]:
        (path/"selection.rs").write_text(source, encoding="utf-8")
        binary = path/"probe"
        subprocess.run(["rustc", "--edition=2021", "-O", "-Adead_code", probe, "-o", binary], check=True)
        result = subprocess.run([binary], capture_output=True)
        if label == "original":
            result.check_returncode()
            print("216 cases passed")
        else:
            assert result.returncode and b"assertion" in result.stderr
            print(label, "rejected")
