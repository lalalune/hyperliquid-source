# SPDX-License-Identifier: MIT
import os,shutil,subprocess,sys
from pathlib import Path
P=Path(__file__).resolve().parent
T=Path(os.environ.get('NODE115_ELF','artifacts/node/115/hl-node')).resolve()
for suffix in ['isolated-a','different/depth/isolated-b']:
 root=P/'.scratch'/suffix
 packet=root/'packet';packet.mkdir(parents=True,exist_ok=True)
 for f in sorted(P.iterdir()):
  if f.is_file():shutil.copyfile(f,packet/f.name)
 target=root/'artifacts/node/115/hl-node';target.parent.mkdir(parents=True,exist_ok=True)
 shutil.copyfile(T,target)
 env=dict(os.environ);env.pop('NODE115_ELF',None);env['PYTHONDONTWRITEBYTECODE']='1'
 print('ISOLATION',suffix,flush=True)
 subprocess.run([sys.executable,'-B',str(packet/'replay.py')],cwd=root,env=env,check=True)
