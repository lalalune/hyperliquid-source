"""Census of the proxy header names read by UserIp::from_headers against node #115 bytes."""
import hashlib, io, json, re, struct, sys
from pathlib import Path
import numpy as np
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
BIN = ROOT / "artifacts/node/115/hl-node"
SRC = ROOT / "src/info-api/src/router.rs"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

data = BIN.read_bytes()
assert hashlib.sha256(data).hexdigest() == SHA
low = data.lower()
# The names UserIp::from_headers matched before the header chain was removed
# from src/info-api/src/router.rs (UserIp is now the socket peer).
names = ['ali-cdn-real-ip', 'cf-connecting-ip', 'cloudfront-viewer-address', 'fastly-client-ip', 'fly-client-ip', 'forwarded', 'x-appengine-user-ip', 'x-azure-clientip', 'x-forwarded-for', 'x-nf-client-connection-ip', 'x-real-ip']
elf = ELFFile(io.BytesIO(data))

def vaddr(off):
    for s in elf.iter_segments():
        if s["p_type"] == "PT_LOAD" and s["p_offset"] <= off < s["p_offset"] + s["p_filesz"]:
            return off - s["p_offset"] + s["p_vaddr"]

def offset(va):
    for s in elf.iter_segments():
        if s["p_type"] == "PT_LOAD" and s["p_vaddr"] <= va < s["p_vaddr"] + s["p_filesz"]:
            return va - s["p_vaddr"] + s["p_offset"]

def rip_refs(target):
    t = elf.get_section_by_name(".text")
    b = np.frombuffer(data, dtype=np.uint8, count=t["sh_size"], offset=t["sh_offset"])
    n = len(b) - 4
    d = b[0:n].astype(np.int64) | (b[1:n + 1].astype(np.int64) << 8) | (b[2:n + 2].astype(np.int64) << 16) | (b[3:n + 3].astype(np.int64) << 24)
    d = np.where(d >= 2 ** 31, d - 2 ** 32, d)
    hit = np.nonzero(t["sh_addr"] + np.arange(n) + 4 + d == target)[0]
    return [hex(t["sh_addr"] + int(i)) for i in hit]

def relocated_to(va):
    rel = elf.get_section_by_name(".rela.dyn")
    out = []
    for r in rel.iter_relocations():
        if r["r_info_type"] == 8 and r["r_addend"] == va:
            out.append(r["r_offset"])
    return out

headers = [dict(name=n, case_insensitive_hits=low.count(n.encode())) for n in names]
std_block = b"forwardedif-modified-since"
controls = {}
for c in ("info_server/src/user_ip.rs",
          "axum::extract::connect_info::ConnectInfo<core::net::socket_addr::SocketAddr>",
          "Extension of type"):
    controls[c] = data.count(c.encode())
loc_file = data.index(b"info_server/src/user_ip.rs")
loc_str_va = vaddr(loc_file)
locs = []
for r in relocated_to(loc_str_va):
    ln, col = struct.unpack_from("<II", data, offset(r) + 16)
    locs.append(dict(location=hex(r), line=ln, column=col, code_refs=rip_refs(r)))
report = dict(
    target=dict(path="artifacts/node/115/hl-node", sha256=SHA),
    source=dict(path="src/info-api/src/router.rs", function="UserIp::from_headers"),
    headers=headers,
    headers_absent=[h["name"] for h in headers if h["case_insensitive_hits"] == 0],
    forwarded_in_http_standard_header_block=data.count(std_block),
    forwarded_other_contexts=[data[i:i + 16].decode("latin1") for i in (m.start() for m in re.finditer(b"(?i)forwarded", data)) if not data[i:].startswith(std_block)],
    controls=controls,
    user_ip_rs_string_vaddr=hex(loc_str_va),
    user_ip_rs_locations=locs,
)
json.dump(report, sys.stdout, indent=1)
print()
