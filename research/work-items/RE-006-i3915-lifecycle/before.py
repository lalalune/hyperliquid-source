"""Record the old Book's first divergence per scenario, without editing source."""
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
CRATE = ROOT / 'src/node115-orderbook'


def main():
    base = ROOT / 'work/lifecycle'
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=base) as tmp:
        out = Path(tmp)
        shutil.copytree(CRATE / 'src', out / 'src')
        shutil.copy(CRATE / 'Cargo.lock', out)
        old = subprocess.check_output(['git', 'show', BASE+':src/node115-orderbook/src/matching.rs'], cwd=ROOT)
        (out / 'src/matching.rs').write_bytes(old)
        toml = (CRATE / 'Cargo.toml').read_text(encoding="utf-8").replace('path = "../', f'path = "{ROOT}/src/')
        (out / 'Cargo.toml').write_text(toml, encoding="utf-8")
        (out / 'tests').mkdir()
        # The old trait and enums lack the reservation hook, the two resting
        # limit variants and the incompatible amendment variant. Omit their
        # arms from the test, and omit just the reservation input records.
        src = (CRATE / 'tests/lifecycle_115.rs').read_text(encoding="utf-8").split('#[test]')[0]
        src = re.sub(r'    fn reserve_resting.*?(?=    fn on_fill)', '', src, flags=re.S)
        src = re.sub(r'        OrderStatus::RestingLimit .*?\n        }', '', src, flags=re.S)
        src = re.sub(r' +(?:InsertError::RestingLimit|Err\(ModifyError::NotAllowed\)) => .*?\n', '\n', src)
        src = src.replace('../../../research/work-items/RE-006-i3915-lifecycle/book.tsv', str(HERE/'book.tsv'))
        # Do not feed an inferred risk value to a call that #115 never made.
        # The unexpected callback itself constitutes an observed divergence.
        src += '''
#[test]
fn first_divergence() {
    let mut found = 0;
    let filtered = VECTORS.lines().filter(|row| !row.starts_with("reserve ")).collect::<Vec<_>>().join("\\n");
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    for section in filtered.split("scenario ").skip(1) {
        let label = section.split_whitespace().next().unwrap();
        let outcome = std::panic::catch_unwind(|| replay(&format!("scenario {section}")));
        match outcome {
            Ok(_) => println!("{label} matches"),
            Err(e) => {
                found += 1;
                let text = e.downcast_ref::<String>().map(String::as_str).or_else(|| e.downcast_ref::<&str>().copied()).unwrap();
                println!("{label} {text}");
            }
        }
    }
    std::panic::set_hook(original);
    assert_eq!(found, 18);
    println!("first divergence in {found} scenarios");
}
'''
        (out / 'tests/lifecycle.rs').write_text(src, encoding="utf-8")
        subprocess.run(['cargo', 'test', '--quiet', '--offline', '--locked', '--target-dir', str(out/'target'),
                        '--test', 'lifecycle',
                        '--', '--nocapture'], cwd=out, check=True)


if __name__ == '__main__':
    main()
