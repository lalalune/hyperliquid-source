"""Use the repository census registrar and the existing staking shard adapter."""
import runpy
import census

if __name__ == "__main__":
    adapter = census.HERE.parent / "RE-008-staking-byte-sequences/register.py"
    runpy.run_path(str(adapter), run_name="__main__")
    # Keep the existing shard's two-space JSON formatting after registration.
    import json
    shard = census.ROOT / "research/byte-windows/fp-staking.json"
    shard.write_text(json.dumps(json.loads(shard.read_bytes()), indent=2) + "\n", encoding="utf-8")
