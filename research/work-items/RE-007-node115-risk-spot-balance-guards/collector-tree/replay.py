"""Static #115 call edges and value layout, plus source-only Rust controls."""
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile

import capstone as cs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import Target, TARGET_SHA256

if not __debug__:
    raise RuntimeError("assertions required")
t = Target()
print("RE-007 #115", TARGET_SHA256, "Capstone", cs.__version__)
print(sp.check_output(["rustc", "-V"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
catalogue = Path("research/catalogue/byte-coverage.json").read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
caller = 0x3bf4430
assert caller + t.fde_extent(caller) == 0x3bf48df
print("caller FDE", hex(caller), hex(0x3bf48df))
code = {}


def decode(start, end):
    for i in md.disasm(t.read(start, end-start), start):
        code[i.address] = i
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
    assert i.address + i.size == end


decode(0x3bf45b1, 0x3bf45bb)
decode(0x3bf467e, 0x3bf46c1)
decode(0x3bf4742, 0x3bf4786)
decode(0x3bf47d0, 0x3bf47f9)
decode(0x3bf481f, 0x3bf4889)
for pc, callee in [(0x3bf467e, 0x3c6ddd0), (0x3bf47d3, 0x37c2ef0),
                   (0x3bf4837, 0x3bf4950), (0x3bf4869, 0x392e6b0)]:
    i = code[pc]
    assert i.mnemonic == "call" and i.operands[0].imm == callee
    size = t.fde_extent(callee)
    digest = sha(t.read(callee, size))
    marker = f'"start":{callee},"end":{callee+size},'.encode()
    pos = catalogue.index(marker)
    row = json.loads(catalogue[catalogue.rindex(b"{",0,pos):catalogue.index(b"}",pos)+1])
    assert digest == row["target_body_sha256"]
    print(hex(pc), "->", hex(callee), "FDE", size, digest, row["id"],
          "catalogue raw", row["raw_equal_bytes"], "qualified", row["relocation_qualified"])
decode(0x37c2ef0, 0x37c2f37)
decode(0x37c30c1, 0x37c30e8)
decode(0x392e6b0, 0x392e6d8)
assert code[0x3bf45b1].operands[1].imm & ((1<<64)-1) == (1<<63)+1
assert code[0x3bf476e].op_str == "qword ptr [rsp + 0x68], rdx"
assert code[0x3bf4773].op_str == "qword ptr [rsp + 0x70], rdi"
assert code[0x37c2ef1].op_str == "rax, qword ptr [rdi + 0x40]"
assert code[0x37c30c1].op_str == "rax, [rdx + rdx*4]"
assert code[0x37c30c5].op_str == "rax, [rcx + rax*4]"
assert code[0x37c30d3].op_str == "rdx, rcx"
stride = 1 << code[0x37c30cf].operands[1].imm
offset = code[0x3bf47dd].operands[1].mem.disp
assert (stride, offset) == (16, 8)
assert code[0x3bf47db].operands[0].imm == 0x3bf481f
assert code[0x3bf4864].op_str == "rdi, [rsp + 0x18]"
print("value stride and offset", stride, offset)
src = Path("src/node115-risk-spot-balance-guards/src").resolve()
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    probe = path/"probe.rs"
    probe.write_text(f"""
#[path="{src}/caller_inputs.rs"] mod caller_inputs;
mod selection;
fn main() {{
    for len in 0..=140 {{
        for seed in [0, 1, u64::MAX-2, u64::MAX] {{
            let mut rows = selection::TreeRows::new();
            let mut sum = 0u128;
            let mut carries = 0;
            for j in 0..len {{
                let mut v = [999u64; {stride//8}];
                let amount = if j == 0 {{ seed }} else {{ (j % 4) as u64 }};
                v[{offset//8}] = amount;
                rows.insert([j as u8;20],v);
                sum += amount as u128;
                if sum > u64::MAX as u128 {{ carries += 1; sum = u64::MAX as u128; }}
            }}
            let mut reports = vec![];
            let mut calls = 0;
            let expected = rows.clone();
            let got = selection::guarded_tree(&[[0;15]],&[[0;20]],0,0,
                |_| rows, |k| reports.push(k), |_,_,total| {{
                    calls += 1;
                    assert_eq!(total, sum as u64);
                    if len%2 == 0 {{ Err(0x14) }} else {{ Ok(333) }}
                }});
            assert_eq!(calls,1);
            assert_eq!(reports,vec![0;carries]);
            assert_eq!(got,if len%2 == 0 {{ Err(0x14) }} else {{ Ok(expected) }});
        }}
    }}
}}
""", encoding="utf-8")
    source = (src/"selection.rs").read_text(encoding="utf-8")
    for label, body in [("original", source), ("wrong word", source.replace("value[1]", "value[0]")),
                        ("skip first", source.replace("tree.iter()", "tree.iter().skip(1)")),
                        ("lost error", source.replace("guard(&keys.users[1], token, total)?;",
                                                      "let _ = guard(&keys.users[1], token, total);"))]:
        (path/"selection.rs").write_text(body, encoding="utf-8")
        sp.run(["rustc","--edition=2021","-O","-Adead_code",probe,"-o",path/"probe"],check=True)
        run = sp.run([path/"probe"], capture_output=True)
        if label == "original":
            run.check_returncode()
            print("564 cases passed")
        else:
            assert run.returncode and b"assertion" in run.stderr
            print(label, "rejected")
    # Independent size check of an isolated representative, with no placement.
    isolated = path/"isolated.rs"
    isolated.write_text("""use std::collections::btree_map::Iter;
#[no_mangle]
pub static NEXT: fn(&mut Iter<'static,[u8;20],[u64;2]>)->Option<(&'static [u8;20],&'static [u64;2])> = Iterator::next;
""", encoding="utf-8")
    obj = path/"isolated.o"
    sp.run(["rustc","--crate-type","lib","-O","-C","overflow-checks=yes","--emit=obj",
            isolated,"-o",obj], check=True)
    names = sp.check_output(["objdump","-h",obj],text=True).splitlines()
    section, = [s.split()[1] for s in names if ".text." in s and "4next" in s]
    sp.run(["objcopy","--dump-section",f"{section}={path}/body",obj],check=True)
    body = (path/"body").read_bytes()
    print("isolated next",len(body),sha(body),"target",t.fde_extent(0x37c2ef0))
