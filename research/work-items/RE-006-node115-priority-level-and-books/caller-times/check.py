"""RE-006 #3915. Read-only checks of selected #115 ELF virtual addresses."""
from datetime import date, timedelta
from hashlib import file_digest
from pathlib import Path
from subprocess import check_output

node = Path("artifacts/node/115/hl-node")
with node.open("rb") as stream:
    digest = file_digest(stream, "sha256").hexdigest()
if digest != "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
    raise ValueError(digest)
print("RE-006 #3915 Linux x86-64 node #115", digest)
print(check_output(["objdump", "-V"], text=True).splitlines()[0])

# Inclusive instruction starts, decoded from the enclosing unwind starts.
samples = {
    "23ebea0": "23ebeb1-23ebeb6 23ebef7 23ec1b0 23ecd7a 23ece0e-23ece12 "
               "23ede8e-23edea3 23ee0b9-23ee0c1 23ee127-23ee13c 23ee239-23ee24c "
               "23ee2bc 23ee650 23ee7b5 23ee8d1-23ee916 23ee97e-23ee996 23ee9ac 23ee9ca-23ee9e8 "
               "23ee9f8-23eea10 23eea27 23eea45-23eeaba",
    "24c43b0": "24c43b4-24c43bd 24c43d6-24c4406",
    "23ce3e0": "23ce3f1 23ce433 23cf51e-23cf546 23cf5af-23cf5bf 23cf61c-23cf621 "
               "23cf850-23cf879 23cf893-23cf8b2 23cf917-23cf98e 23cf9a8 23cf9ed "
               "23cfb2e-23cfb38 23cfb47-23cfb66 23cfb7a 23cfb9a",
    "23fea20": "23fea31-23fea37 23fea7d-23feaa1 23feab9-23feabd 23feae4 23feb10-23feb17 "
               "23feb70-23feb96 23fec3b-23fec49 23fec71-23fec84 23fecb8-23fed46 "
               "23ff08c-23ff093 23ff0e5-23ff101 23ff1a0-23ff1cd 23ff20f-23ff227",
}
index = Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()
ops = {}
for start, ranges in samples.items():
    row, = (line for line in index if line.startswith("0x" + start + "\t"))
    print(row)
    end = row.split()[1]
    dump = check_output(["objdump", "-dw", "-Mintel", "--start-address=0x" + start,
                         "--stop-address=" + end, node], text=True)
    selected = {}
    for line in dump.splitlines():
        if "\t" in line:
            selected[line.split(":")[0].strip()] = line.split(" <")[0].rstrip()
    ops.update(selected)
    for span in ranges.split():
        bounds = span.split("-")
        assert all(addr in selected for addr in bounds)
        for addr, line in selected.items():
            if bounds[0] <= addr <= bounds[-1]:
                print(line)

# Use the actual immediates from the positive-year ring path.
def imm(addr):
    return int(ops[addr].rsplit(",", 1)[1], 16)


def millis(packed, seconds, nanos):
    y = (packed >> imm("23fec74")) - 1
    ordinal = (packed >> imm("23fecb8")) & imm("23fecbb")
    century = (y * imm("23fecd2")) >> imm("23fece0")
    days = ((y * imm("23fecc4")) >> imm("23feccb")) - century + (century >> imm("23fecea")) + ordinal
    days += imm("23fecf4") - 2**32
    fraction = (nanos * imm("23fed09")) >> imm("23fed10")
    return max(0, (days * imm("23fecfd") + seconds) * imm("23fed14") + fraction)


for site in ("23ee8fd", "23cf954"):
    assert ops[site].endswith("call   23fea20")
for site in ("23ee23e", "23cf93c"):
    assert ops[site].endswith("xmm0,QWORD PTR [rcx+0xa58]")
print("Expiry calls and window loads: 4/4")
epoch = date(1970, 1, 1)
for i in range(146097):
    day = epoch + timedelta(days=i)
    ordinal = (day - date(day.year, 1, 1)).days + 1
    packed = (day.year << 13) | (ordinal << 4)
    assert millis(packed | (i & 15), 86399, 999999999) == (i + 1) * 86400000 - 1
print("Gregorian cycle: 146097/146097 last milliseconds agree with datetime")

jan1 = (1970 << 13) | 16
assert millis((1969 << 13) | (365 << 4), 86399, 999999999) == 0
print("1969 final millisecond clamped to 0")
for ns in (999999, 1000000):
    now = millis(jan1, 1, ns)
    # Start 1000 ms, window 0.001 s. Compare two unsupported substitutes.
    start, delay = 1000, 1
    due = now >= start + delay
    stale_clock = start >= start + delay
    zero_window = now >= start
    print(f"ns={ns} now={now} {due=} {stale_clock=} {zero_window=}")
    assert due == (ns == 1000000)
    assert due != (zero_window if ns == 999999 else stale_clock)
