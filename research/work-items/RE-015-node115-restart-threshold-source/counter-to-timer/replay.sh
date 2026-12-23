set -euo pipefail
t=artifacts/node/115/hl-node
echo "RE-012 #3927 #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $t" | sha256sum -c -
sha256sum "$t"
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version | head -1
readelf -wF "$t" | grep 'FDE.*pc=0*2aeaef0'
readelf -Wr "$t" | grep -E '^00000000064(df4a0|e1200|e7460) '
for pair in '2aeffc2 2af018a' '2af01d8 2af0205' '2af04dc 2af0529'; do
    set -- $pair
    objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$t"
done
python3 - <<'PY'
from struct import unpack_from
b=open('artifacts/node/115/hl-node','rb').read()
for a,x in [(0x459568,600.),(0x458eb0,2.),(0x458dc8,-1.)]:
    print(hex(a), b[a:a+8].hex(),x)
    assert unpack_from('<d',b,a)[0]==x
# Each predicate skips the release block or selects the reset/ready path.
for pc,op,target in [(0x2aeffca,0x77,0x2aeffe1),(0x2af0128,0x72,0x2af0157),
                    (0x2af013b,0x74,0x2af014c),(0x2af01df,0x74,0x2af01fc),
                    (0x2af01eb,0x74,0x2af01fc),(0x2af04f6,0x74,0x2af051d),
                    (0x2af0507,0x74,0x2af051d)]:
    raw=b[pc-4096:pc-4094]
    def valid(x):
        return x[0]==op and pc+2+int.from_bytes(x[1:],'little',signed=True)==target
    assert valid(raw)
    for i in range(16):
        assert not valid((int.from_bytes(raw,'little')^(1<<i)).to_bytes(2,'little'))
    print(hex(pc),raw.hex(),hex(target),'16 mutations rejected')
for pc in [0x2af0146,0x2af01f6,0x2af0517]:
    raw=b[pc-4096:pc-4090]
    assert raw[:2]==bytes.fromhex('ff15')
    slot=pc+6+unpack_from('<i',raw,2)[0]
    assert slot==0x64df4a0
    print(hex(pc),raw.hex(),hex(slot))
PY
for s in src/node115-restart-{threshold,delay}; do
    sha256sum "$s"/{Cargo.toml,Cargo.lock,src/*.rs,tests/*.rs}
    for profile in dev release; do
        echo "$s $profile"
        cargo test --offline --locked --profile "$profile" --manifest-path "$s/Cargo.toml" -q
    done
done
