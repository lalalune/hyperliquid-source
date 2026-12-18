set -eu
p=$(dirname "$0")
out=$1
mkdir -p work/v75/noinline
cp "$p"/{Cargo.toml,Cargo.lock,lib.rs,sub_account.rs,build.sh,main.rs} work/v75/noinline/
sed -i '/#\[inline(always)\]/d' work/v75/noinline/lib.rs
sed -i 's@v75/source@v75/other@' work/v75/noinline/build.sh
bash work/v75/noinline/build.sh "$out"
python3 - "$out" <<'PY'
from elftools.elf.elffile import ELFFile
from pathlib import Path
import sys
with (Path(sys.argv[1])/'x86_64-unknown-linux-gnu/release/hl_i3925_subacct_abi').open('rb') as f:
    tab = ELFFile(f).get_section_by_name('.symtab')
    size, = (s['st_size'] for s in tab.iter_symbols() if 'create_sub_account' in s.name and s['st_size'])
    print('without forced Hash inlining',size,'target',1649)
    assert size == 1648
PY
