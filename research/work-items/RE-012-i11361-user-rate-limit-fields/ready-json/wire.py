# SPDX-License-Identifier: MIT
"""RE-012 #11361 join the verified ready words with the #115 HTTP selector."""
import contextlib
import hashlib
import io
import struct
import subprocess as sp
import sys
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
prior = here.parent / "ready-volume"
sys.path.insert(0, str(prior))
with contextlib.redirect_stdout(io.StringIO()) as replay:
    import compare as c

c.check(replay.getvalue() == (prior / "compare.log").read_text(), "projection replay")
sys.path.insert(0, str(here.parents[1] / "RE-015-i3921-info-reply-bytes-115"))
import verify as w

img = c.image
print("RE-012 #11361 Linux x86-64", c.x.SHA256)
for tool in ("cargo", "rustc"):
    print(sp.check_output([tool, "-V"], text=True).strip())
src = c.ROOT / "src"
hl = src / "hl-node/src"
decimal = (hl / "spot_state.rs").read_text()
decimal = decimal[decimal.index("pub(crate) fn decimal"):decimal.index("/// `balances`")]
probe = 'mod spot_state {\n' + decimal + '}\n' + r'''
#[path="user_rate_limit.rs"]
mod user_rate_limit;
fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|n| n.parse().unwrap()).collect();
        println!("{}", user_rate_limit::json(v[0], v[1], v[2]));
    }
}
'''
for f in (hl / "user_rate_limit.rs", src / "info-api/Cargo.lock",
          src / "info-api/src/response/extended.rs"):
    print(f.relative_to(c.ROOT), hashlib.sha256(f.read_bytes()).hexdigest())
print("probe", hashlib.sha256(probe.encode()).hexdigest())
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp)
    sp.run(["cargo", "build", "--offline", "--locked", "--release", "--lib",
            "--manifest-path", src / "info-api/Cargo.toml", "--target-dir", out], check=True)
    (out / "user_rate_limit.rs").write_bytes((hl / "user_rate_limit.rs").read_bytes())
    (out / "main.rs").write_text(probe)
    exe = out / "wire"
    sp.run(["rustc", "--edition=2021", "-O", out / "main.rs", "-L",
            out / "release/deps", "--extern", f"info_api={out}/release/libinfo_api.rlib",
            "-o", exe], check=True)
    lines = sp.check_output([exe], input=c.inputs.encode()).splitlines()

slot = w.TABLE + 22*4
data = img.blob[img.offset(slot):img.offset(slot)+4]
arm = w.TABLE + int.from_bytes(data, "little", signed=True)
print("slot %#x %s -> %#x" % (slot, data.hex(), arm))
starts = [w.SELECTOR, 0x2efe1a0, 0x2edf980]
seen = set()


def render(payload):
    m, heap = w.machine(img)
    mem = m.memory
    mem.put_bytes(w.REPLY, struct.pack("<Q", 24) + payload)
    result = m.run(w.SELECTOR, {c.x.RDI: w.OUT, c.x.RSI: w.REPLY})
    c.check(result == w.OUT and {arm, *starts} <= m.seen, "writer path")
    seen.update(m.seen)

    def get(off):
        return mem.read(w.OUT + off, 8)

    bucket = get(w.HDR_ENTRIES_PTR)
    header = mem.bytes_at(mem.read(bucket+w.BUCKET_VALUE_PTR, 8),
                          mem.read(bucket+w.BUCKET_VALUE_LEN, 8))
    status = mem.read(w.OUT+w.STATUS, 2)
    c.check((get(w.HDR_ENTRIES_LEN), status, header, len(heap.live)) ==
            (1, 200, b"application/json", 4), "response")
    return mem.bytes_at(get(w.BODY_PTR), get(w.BODY_LEN)), m.steps


for i, (line, case) in enumerate(zip(lines, c.cases, strict=True)):
    payload, _ = c.project(case)
    body, steps = render(payload)
    print(i, payload.hex(), steps, 200, "application/json", body.decode())
    c.check(body == line, "Rust mismatch " + repr(line))
    if i == 0:
        for off in (6, 8, 16, 24):
            altered = bytearray(payload)
            altered[off] ^= 1
            changed, _ = render(bytes(altered))
            c.check(changed != line, "undetected corruption")
            print("REJECT payload+%d" % off, changed.decode())
ranges = [img.exact_fde(a) for a in starts]
c.dump(starts, {pc for pc in seen if any(lo <= pc < hi for lo, hi in ranges)})
