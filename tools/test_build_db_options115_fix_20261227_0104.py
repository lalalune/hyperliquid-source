import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from build_db_options115 import build_db_options, default_immutable, default_mutable

imm = default_immutable(); mut = default_mutable()
mut["max_subcompactions"] = 0x100000001      # u32 field
mut["max_background_jobs"] = 0x80000000      # i32 field
mut["max_total_wal_size"] = (1 << 64) + 5    # u64 field
imm["env"] = (1 << 64) + 0x1234              # ptr field
output, events, registry, image = build_db_options(imm, mut)
assert output["max_subcompactions"] == 1, output["max_subcompactions"]
assert output["max_background_jobs"] == -(1 << 31), output["max_background_jobs"]
assert output["max_total_wal_size"] == 5, output["max_total_wal_size"]
assert output["env"] == 0x1234, output["env"]
assert len(image) == 0x290
print("ok")
