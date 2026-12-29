#!/usr/bin/env python3
"""No-argument, offline replay; executes only freshly compiled Rust tests."""
import hashlib,json,os,pathlib,subprocess,tempfile
HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parents[2]
assert __debug__, 'Run with Python assertions enabled'
for line in (HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
 digest,name=line.split('  ',1)
 assert hashlib.sha256((HERE/name).read_bytes()).hexdigest()==digest,name
inputs=json.loads((HERE/'inputs.json').read_text(encoding="utf-8"))
for name,digest in inputs['source_inputs'].items():
 assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
assert hashlib.sha256((ROOT/'artifacts/node/115/hl-node').read_bytes()).hexdigest()==inputs['target_sha256']
version=subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
assert 'release: 1.95.0' in version and 'host: x86_64-unknown-linux-gnu' in version
print(version,flush=True)
(ROOT/'work').mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='nested-remove-',dir=ROOT/'work') as tmp:
 tmp=pathlib.Path(tmp)
 env=os.environ.copy();env['CARGO_TARGET_DIR']=str(tmp/'target');env['RUSTFLAGS']='-C save-temps -C symbol-mangling-version=v0';env['CARGO_BUILD_JOBS']='2'
 manifest=ROOT/'research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc6_nearhit_rv1/Cargo.toml'
 with (tmp/'build.log').open('w') as log:
  result=subprocess.run(['cargo','+1.95.0','build','-j2','--release','--offline','--locked','--target','x86_64-unknown-linux-gnu','--manifest-path',str(manifest)],cwd=ROOT,env=env,stdout=log,stderr=subprocess.STDOUT)
 if result.returncode:
  print((tmp/'build.log').read_text(encoding="utf-8"));raise SystemExit(result.returncode)
 subprocess.run(['python3','-B',str(HERE/'check.py'),str(tmp/'target')],cwd=ROOT,check=True)
 subprocess.run(['rustc','+1.95.0','--edition=2021','--test','-Copt-level=3','-Coverflow-checks=yes',str(HERE/'boundaries.rs'),'-o',str(tmp/'boundary-tests')],check=True)
 subprocess.run([str(tmp/'boundary-tests')],check=True)
print('PASS: manifest, fourteen exact source inputs, fresh offline build, static comparison and two boundary tests')
