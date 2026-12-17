set -eu
r=$(dirname "$0")
q="$r/../adapter-unwind"
s=src/node115-certificate-caller
mkdir -p work
sha256sum "$s"/src/{owners,retained}.rs "$s"/tests/validation.rs "$s"/Cargo.lock "$r"/driver.rs "$q"/adapter.rs
bash "$q/check.sh" >work/i3926-verified
grep -E '^(rustc |host:|LLVM|GNU|FDE|certificate adapter|owner pair)' work/i3926-verified
# Expose fields only to construct and inspect test snapshots across crates.
sed -e 's/Pair(Block, List)/Pair(pub Block, pub List)/' \
    -e 's/(\*mut AtomicUsize)/(pub *mut AtomicUsize)/' \
    -e 's/Error(ErrorTag, /Error(pub ErrorTag, pub /' "$q/adapter.rs" >work/adapter_test.rs
rustc --edition 2021 -O -C codegen-units=1 --crate-type rlib --crate-name adapter work/adapter_test.rs -o work/libadapter.rlib
member=$(ar t work/libadapter.rlib | grep '\.o$')
ar p work/libadapter.rlib "$member" >work/combined.o
rustc --edition 2021 -O --extern adapter=work/libadapter.rlib "$r/driver.rs" -o work/combined
for name in adapt drop_in_place; do
    section=$(objdump -h work/combined.o | awk -v key="$name" '$2==".text.adapt" && key=="adapt" || ($2 ~ /^\.text\..*drop_in_place.*adapter\.\.Pair/ && key=="drop_in_place"){print $2}')
    test -n "$section"
    objcopy -O binary -j "$section" work/combined.o work/i3926-rebuilt
    python3 -c 'import sys,pathlib as p; assert p.Path("work/i3926-rebuilt").read_bytes()==bytes.fromhex(p.Path(sys.argv[1]).read_text())' "$q/$name.hex"
    objcopy -O binary -j ".gcc_except_table.${section#.text.}" work/combined.o work/i3926-table
    python3 - "$name" <<'PYTHON'
from pathlib import Path
import subprocess,sys,re
def get(path):
    info = subprocess.check_output(['readelf','-Wr',path], text=True)
    key = sys.argv[1]
    rows, = [block for block in info.strip().split('\n\n')
             if "'.rela.text." in block.split('\n')[0] and
             (".adapt'" in block.split('\n')[0] if key=="adapt" else key in block.split('\n')[0])]
    return [re.sub('17h[0-9a-f]{16}E','', ' '.join([r[0],r[2],*r[4:]]))
            for r in map(str.split,rows.strip().splitlines()[2:])]
assert get('work/combined.o') == get('work/i3926-adapt1.o')
table = Path('work/i3926-table').read_bytes()
index = 0 if sys.argv[1]=='adapt' else 1
assert table.hex()==[r.split()[-1] for r in Path('work/i3926-verified').read_text().splitlines() if ' LSDA ' in r][index]
PYTHON
    echo "$name compiler text, relocation roles and LSDA identical"
done
work/combined
bash "$r/../attachment-replay/check.sh" >work/i3926-nested
grep -E '^(test result|placed|7936|7,936)|hl-node$' work/i3926-nested
