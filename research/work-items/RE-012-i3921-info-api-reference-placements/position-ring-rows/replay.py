"""Compare logical rows against a byte-addressed two-cursor model."""
import pathlib
import struct
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "position-scan-base"))
from replay import compare, inspect_target, run, target

inspect_target([
    (0x2f06431, 0x2f065d6, "b22ee93ff0abf0a57a07d3bb1c8bb156aa7fde395192934444e7b25311bebf26", 0x2f06431),
    (0x2ee49a0, 0x2ee4b38, "6e6efe912a20873ab63ffe8025b29c88e0a961d44095793ecab60147e9a20a46", 0x2ee49a0),
    (0x2ee4ca1, 0x2ee4d97, "cf990a55ee2b68d1da1a69fcbd3f605b2bee5eb392c76cd791654a4295f20d85", 0x2ee4ca1),
    (0x2ee4fb3, 0x2ee5013, "4a3d51a75ae672e1370adc83cf8f028fe7e4a81223460f0d00410938eb57adb3", 0x2ee4fb3),
    (0x2ee51fc, 0x2ee5209, "33003edbc6ff461d93c889f67536395f79ed444ce0f862794e4e7e467a490654", 0x2ee51fc),
    (0x2ee5257, 0x2ee52c6, "99fe94f4be62f1f65fceccd688d0c2be1deea6ed2d647ea543c43e54d9d7d53e", 0x2ee5257),
    (0x2ee544d, 0x2ee5467, "81c94f6115010c492dacd7726d81ce9361b058efb1ddcd7e6cc49df298f16820", 0x2ee544d),
    (0x2f12bf0, 0x2f12d0d, "560ed399e9bebd245209b023c3d3abc52de8f7fc6b8351ab2a776546448a7a3a", 0x2f12bf0),
    (0x2f06668, 0x2f06693, "1e3970dcecdde5223d645a160c313b74d87c3d93be2f42489632af3256f39504", 0x2f06668),
    (0x2f06772, 0x2f067f4, "8a75445f5fcf4f3c3303c73e395278d03e6d00e9d1d54b66a80679ff768f6be6", 0x2f06772),
])
for line in run("readelf", "-wf", target).splitlines():
    if "pc=0000000002ee49a0" in line or "pc=0000000002f12bf0" in line:
        print(line)
print(next(s for s in run("readelf", "-rW", target).splitlines() if s.startswith("00000000064df508 ")))

def model(n, head, length, skip=1):
    if not length:
        return "-"
    memory = bytes((i*73 + n) % 256 for i in range(n*40))
    start = head - (n if head >= n else 0)
    left = n - start
    end = n if left < length else start + length
    def cursor():
        yield from range(40*start, 40*end, 40)
        yield from range(0, 40*max(0, length-left), 40)
    bounds = cursor()
    for _ in range(skip):
        next(bounds)
    rows = []
    for addr in cursor():
        upper = next(bounds, None)
        key, = struct.unpack_from("<Q", memory, addr)
        value = addr + 8
        word, scale = struct.unpack_from("<qB", memory, value+16)
        limit = "*" if upper is None else str(struct.unpack_from("<Q", memory, upper)[0])
        rows.append(f"{key}/{limit}/{word}/{scale}")
    return " ".join(rows) or "-"

cases = {(n,h,l):model(n,h,l) for n in range(18) for h in range(max(1,2*n)) for l in range(n+1)}
print("no skip mismatches", sum(v != model(*k, skip=0) for k,v in cases.items()))
compare("lib.rs", r"""
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let mut nums = line.split_whitespace().map(|x| x.parse::<usize>().unwrap());
        let n = nums.next().unwrap();
        let mut slots = vec![[0u8;40];n];
        for (i,b) in slots.iter_mut().flatten().enumerate() { *b = (73*i+n) as u8; }
        let rows = candidate::ring_rows(&slots, nums.next().unwrap(), nums.next().unwrap()).unwrap();
        if rows.is_empty() {println!("-"); continue;}
        println!("{}", rows.iter().map(|r| {
            let upper = match r.tag {0=>"*".into(),1=>r.upper.to_string(),_=>panic!()};
            format!("{}/{}/{}/{}",r.lower,upper,r.word_10,r.byte_18)
        }).collect::<Vec<_>>().join(" "));
    }
}
""", cases)
