"""Catalogue retained differences, with the very same dictionary-free inputs."""
from hashlib import sha256
import subprocess
import more
import test as t

fallback = subprocess.Popen([t.OUT / "fallback"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
count = flips = 0


def record(group, frame, cap, label):
    global count, flips
    if group != "flip":
        return
    flips += 1
    fast = t.reference(t.old, frame, cap)
    slow = t.reference(fallback, frame, cap)
    rust = t.request(t.varint(cap)+frame, cap)
    assert rust == slow
    if fast != slow:
        assert label[0] == 2 and slow is None and t.reference(t.new, frame, cap) == fast
        print(*label, sha256(frame).hexdigest(), len(fast), sha256(fast).hexdigest(),
              "error", "error", sep="\t")
        count += 1


print("sample\tflipped_bit\tcompressed_sha256\tnative_n\tnative_sha256\tfallback\trust")
more.boundaries()
more.generated()
more.damage(record)
assert flips == 4072 and not t.failures
for task in (fallback, t.drv, t.old, t.new):
    task.stdin.close()
    assert task.wait() == 0
assert count == 350, count
