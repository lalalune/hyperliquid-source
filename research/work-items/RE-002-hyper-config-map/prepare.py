"""Rebuild the two existing #3929 probes with one inferred Config member."""
from pathlib import Path
import hashlib, shutil, tarfile, tomllib

for version, base in [('0.14.16','hyper-fork'), ('0.14.29','h2')]:
    src = Path(f'research/work-items/RE-002-i3929-{base}-tracing-log-census/harness')
    lock = (src/'Cargo.lock').read_text(encoding="utf-8")
    pkg, = [x for x in tomllib.loads(lock)['package'] if x['name']=='hyper' and x['version']==version]
    archive, = (Path.home()/'.cargo/registry/cache').glob(f'*/hyper-{version}.crate')
    assert hashlib.sha256(archive.read_bytes()).hexdigest() == pkg['checksum']
    for variant in ['tail','map','plain']:
        dest = Path('work') / f'hcfg{version[-2:]}{variant}'
        shutil.copytree(src,dest,dirs_exist_ok=True)
        with tarfile.open(archive) as tar:
            tar.extractall(dest,filter='data')
        crate = dest / f'hyper-{version}'
        http = crate/'src/client/connect/http.rs'
        if variant!='plain':
            s = http.read_text(encoding="utf-8")
            assert s.count('    enforce_http: bool,') == 1
            field = '    url_to_socket_addr: Option<std::collections::BTreeMap<String, SocketAddr>>,'
            if variant == 'tail':
                recv = '    recv_buffer_size: Option<usize>,'
                assert s.count(recv) == 1
                s = s.replace(recv, recv+'\n'+field)
                s += "\nconst _: () = assert!(std::mem::offset_of!(Config, url_to_socket_addr) == 0x20);\n"
                s += "const _: () = assert!(std::mem::offset_of!(Config, enforce_http) == 0x70);\n"
            else:
                s = s.replace('    enforce_http: bool,',field+'\n    enforce_http: bool,')
            for val in ['true','false']:
                s = s.replace(f'enforce_http: {val},',f'url_to_socket_addr: None,\n                enforce_http: {val},')
            http.write_text(s, encoding="utf-8")
        with (dest/'Cargo.toml').open('a') as f:
            print(f'\n[patch.crates-io]\nhyper = {{ path = "hyper-{version}" }}',file=f)
        fields = f'source = "{pkg["source"]}"\nchecksum = "{pkg["checksum"]}"\n'
        assert lock.count(fields)==1
        (dest/'Cargo.lock').write_text(lock.replace(fields,''), encoding="utf-8")
        print(dest, pkg['checksum'], hashlib.sha256(http.read_bytes()).hexdigest())
