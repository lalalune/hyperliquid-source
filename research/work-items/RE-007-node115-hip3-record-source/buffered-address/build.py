import runpy, sys, subprocess
from pathlib import Path
here = Path(__file__).resolve().parent
loop = here.parents[1]/'RE-010-dex-sub-deployer-loop'
build = runpy.run_path(str(loop/'census.py'))['build']
run = subprocess.run
def compile_probe(*args, **kw):
    lib = kw['cwd']/'l/src/lib.rs'
    src = lib.read_text(encoding="utf-8")
    old = '#[derive(Serialize)]\npub struct User([u8; 20]);'
    assert src.count(old)==1
    src = src.replace(old,(here/'user.rs').read_text(encoding="utf-8"))
    src = src.replace('    both::<Hip3DeployAction>();','    core::hint::black_box(std::collections::btree_map::Iter::<User, ()>::next);\n    both::<Hip3DeployAction>();')
    lib.write_text(src, encoding="utf-8")
    manifest = kw['cwd']/'l/Cargo.toml'
    vendor = '../../../../../src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0'
    manifest.write_text(manifest.read_text(encoding="utf-8")+f'\nimpl-serde = {{ path = "{vendor}" }}\n', encoding="utf-8")
    run(['cargo','+1.95.0','metadata','--offline','--format-version','1'],
        stdout=subprocess.DEVNULL, **kw)
    return run(*args, **kw)
subprocess.run = compile_probe
try:
    build(Path(sys.argv[1]).resolve())
finally:
    subprocess.run = run
