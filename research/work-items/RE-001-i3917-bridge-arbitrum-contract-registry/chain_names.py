"""Print the 11 names behind the chain Display jump table 0x46a0bc (target 0x1603620). Static read only."""
import struct
b = open("artifacts/node/115/hl-node", "rb").read()
jt = 0x46a0bc
import subprocess, re
out = subprocess.check_output(["objdump", "-d", "--no-show-raw-insn", "--start-address=0x1603620", "--stop-address=0x1603720", "artifacts/node/115/hl-node"], text=True).splitlines()
names, cur = {}, None
for l in out:
    m = re.match(r"\s*([0-9a-f]+):\s+lea\s+\S+\(%rip\),%rsi\s+\S+ ([0-9a-f]+)", l)
    if m:
        cur = (int(m.group(1), 16), int(m.group(2), 16))
    m2 = re.match(r"\s*[0-9a-f]+:\s+mov\s+\$0x([0-9a-f]+),%edx", l)
    if m2 and cur:
        names[cur[0]] = b[cur[1]:cur[1] + int(m2.group(1), 16)].decode()
        cur = None
for i in range(11):
    t = jt + struct.unpack_from("<i", b, jt + 4 * i)[0]
    print(i, hex(t), names[t])
