"""Compare Rust against the repository's static instruction evaluator, from root."""
from pathlib import Path
import hashlib
import subprocess
import sys
import tempfile

sys.path.insert(0, "tools")
import vault_base_conversion115 as target

digest = hashlib.sha256(Path("artifacts/node/115/hl-node").read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #115", digest)
harness = target.Harness(target.load_image())
rows = []
for tag in [0, 1, 256, 257, 0xffffffff]:
    for divisor in [1, 13, 0xffffffff, 1 << 32, (1 << 32)+13]:
        for cap in [0, 1, 255, 256, 259]:
            for mode in [1, 4]:
                for include in [False, True]:
                    row = target.row_value(tag, divisor & 0xffffffff, 7, -3)
                    case = target.Case("width", "deque", [(10000, row)], [101],
                                       flag=int(include), mode=mode, capb=cap & 255,
                                       junk=cap >> 8, start=5, cap=2)
                    try:
                        raw, events = harness.run(case)
                        result = target.signed_view(raw)
                    except target.Halt as error:
                        assert str(error).startswith("division by zero at "), error
                        result, events = ("halt",), []
                    assert not events
                    if result[0] == "halt":
                        assert (divisor & 0xffffffff) == 0 or (mode == 4 and cap & 255 == 0)
                        want = "None"
                    else:
                        assert result[0] == "ok", result
                        want = "Some(" + str(result[1:]) + ")"
                    rows.append(f"({tag},{divisor},{cap},{mode},{str(include).lower()},{want})")

code = """use vaults::amount::*;
fn main() {
    let cases: &[(u32,u64,u64,u8,bool,Option<(i64,u64,u64,i64)>)] = &[ROWS];
    let mut failures = 0;
    for &(tag,divisor,cap,m,include,want) in cases {
        let row = ConversionRow {tag:tag as _,divisor,offset:7,multiplier:-3,precision:0};
        let mode = if m==1 {ConversionMode::DirectDivisor} else {ConversionMode::CappedDivisor};
        let got = match accumulate_base_conversion(5,include,&[(10000,row)],&[101],mode,cap,|_,_,_| unreachable!()) {
            Ok(a) => Some((a.signed_total,a.unsigned_second,a.unsigned_magnitude,a.signed_offset_total)),
            Err(ConversionStop::DivideByZeroHalt) => None,
            Err(e) => panic!("{e:?}"),
        };
        if want != got {
            println!("tag={tag} div={divisor} cap={cap} mode={m} include={include} got={got:?} expected={want:?}");
            failures += 1;
        }
    }
    println!("cases={} mismatches={failures}",cases.len());
    if failures>0 {std::process::exit(1)}
}"""
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path/"check.rs").write_text(code.replace("ROWS", ",".join(rows)), encoding="utf-8")
    subprocess.run(["rustc","--edition=2021",str(path/"check.rs"),"-L","dependency=work/vault/debug/deps",
                    "--extern","vaults=work/vault/debug/libvaults.rlib","-o",str(path/"check")],check=True)
    raise SystemExit(subprocess.run([path/"check"]).returncode)
