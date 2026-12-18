"""Compile two bounded codegen controls without changing the reconstructed source."""
import json
import os
import subprocess
import tempfile
import verify as probe
import unwind

def run():
    rows=[]
    # Reuse only the build dependency cache, retaining each result under ignored work/.
    with tempfile.TemporaryDirectory(prefix='consensus-high-control-home-') as home:
        env=dict(os.environ,CARGO_HOME=home,CARGO_TARGET_DIR=str(probe.OUT/'controls'),
                 RUSTFLAGS='-C link-arg=-Wl,--emit-relocs')
        for name,flags in [('opt2',['-C','opt-level=2']),('cgu16',['-C','codegen-units=16'])]:
            subprocess.run(['cargo','+1.95.0','rustc','--release','--offline','--locked',
                            '--manifest-path',str(probe.HERE/'Cargo.toml'),'--',*flags],env=env,check=True)
            data=(probe.OUT/'controls/release/task-links-drop').read_bytes()
            _,va,body,relocs=probe.extract(data)
            frame=unwind.Image(data).frame(va)
            rows.append(dict(name=name,flags=flags,elf_sha256=probe.digest(data),
                             body=body.hex(),relocations=relocs,frame=unwind.encoded(frame),
                             comparison=probe.compare(body,probe.reader.va_bytes(probe.reader.target_data(),probe.START,123),relocs)))
    return rows
if __name__=='__main__':
    rows=run()
    (probe.HERE/'variants.json').write_text(json.dumps(rows,indent=2)+'\n')
    print(json.dumps([{k:r[k] for k in ('name','comparison')} for r in rows],indent=2))
