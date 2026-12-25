"""payload-recovery wallet/curve objects with the packet's own sources; args: dependency target dir, out dir"""
import sys, subprocess, json
from pathlib import Path
R=Path.cwd(); P=R/'research/work-items/RE-010-i3912-payload-recovery'
sys.path[:0]=[str(P), str(R/'tools')]
D=Path(sys.argv[1]).resolve(); out=Path(sys.argv[2]).resolve(); out.mkdir(parents=True, exist_ok=True)
rows=json.loads((P/'records.json').read_text())['records']
calls="".join(f"run::<{r['index']}>(mode);" for r in rows)
(out/'wallet.rs').write_text((P/'wallet.rs').read_text().replace("// CASES", calls)); (out/'curve.rs').write_bytes((P/'curve.rs').read_bytes())
T='x86_64-unknown-linux-gnu'; deps=D/T/'release/deps'
args=['--target',T,'-L','dependency='+str(deps),'-L','dependency='+str(D/'release/deps')]
for n in ('ethers_core','tikv_jemallocator','anyhow','hex','serde_json'):
    lib=sorted(deps.glob(f'lib{n}-*.rlib'))[0]; args+=['--extern',f'{n}={lib}']
RUST=['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=on']
subprocess.run(RUST+args+["-Cembed-bitcode=yes","--crate-type=rlib","curve.rs"],cwd=out,check=True)
subprocess.run(RUST+args+["--extern","curve=libcurve.rlib","-Clto=thin","-Ccodegen-units=16","wallet.rs"],cwd=out,check=True)
