import importlib.util, pathlib, sys, types
# Stub sibling imports the module expects at import time.
for name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["elf_index"].sections = lambda data: []
sys.modules["elf_index"].unwind_index = lambda data: ([], [])
sys.modules["fde_extents"].eh_frame_records = lambda data, secs: ([], [])
sys.modules["fde_extents"].uleb = lambda *a: (0, 0)
path = pathlib.Path(__file__).resolve().parents[1] / "tools" / "cf_data_validate_options115.py"
spec = importlib.util.spec_from_file_location("cfmod", path)
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def message_for(level):
    cf = mod.default_cf_options()
    cf["compression_per_level"] = [level]
    cf["supported_compression"] = [0]
    return mod.check_compression_supported(cf).state

# RocksDB CompressionType: kZSTDNotFinalCompression = 0x40,
# kDisableCompressionOption = 0xff (see sibling
# tools/check_compression_supported115.py COMPRESSION_NAMES).
assert "ZSTDNotFinal" in message_for(0x40), message_for(0x40)
assert "DisableOption" in message_for(0xFF), message_for(0xFF)
# 8 and 9 are not CompressionType values: no name.
assert "ZSTDNotFinal" not in message_for(8), message_for(8)
assert "DisableOption" not in message_for(9), message_for(9)
print("ok")
