from pathlib import Path
import os,re,shutil,subprocess,sys
sys.path.insert(0,'research/work-items/RE-009-i3923-abci-option-f64-field')
from build import build
root=Path(sys.argv[1])
build(root,'required')
app=root/'probe/app/src/main.rs'
base=app.read_text(encoding="utf-8")
for mode in ('fixed','dynamic','four'):
 def rename(m):
  idx=rename.count
  rename.count+=1
  return ('p'+str(idx).zfill(2) if idx>1 else ('gms','vms')[idx]) + ('x' if mode=='four' else '')+': f64,'
 rename.count=0
 if mode=='dynamic':
  text=base.replace('partial_liquidation_cooldown:', 'max_order_distance_from_anchor:').replace('settle_price:', 'max_hlp_withdraw_fraction_per_day:').replace('premium:', 'delay_scale:')
 else:
  text=re.sub(r'\w+: f64,',rename,base.replace('    #[serde(rename = "A")]\n',''))
 app.write_text(text, encoding="utf-8")
 subprocess.run(['cargo','+1.95.0','build','--offline','--locked','--release','-j4','--manifest-path',root/'probe/Cargo.toml','--target-dir',root/'target'],env=dict(os.environ,RUSTFLAGS='-Csave-temps'),check=True)
 (root/mode).mkdir(exist_ok=True)
 shutil.copyfile(app,root/mode/'main.rs')
 for obj in (root/'target/release/deps').glob('app-*.rcgu.o'):
  shutil.copyfile(obj,root/mode/obj.name)
