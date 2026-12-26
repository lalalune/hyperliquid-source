"""RE-009-i3923-abci-large-structs-wave11 verify.py must reject a MANIFEST that omits packet files."""
import hashlib, importlib.util, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3923-abci-large-structs-wave11'


def main():
    spec = importlib.util.spec_from_file_location('verify_0734', PACKET / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        (packet / 'README.md').write_text('x\n')
        (packet / 'records.json').write_text('{}\n')
        readme_hash = hashlib.sha256(b'x\n').hexdigest()
        # Manifest lists README.md six times; records.json is a packet file it omits.
        (packet / 'MANIFEST.sha256').write_text(f'{readme_hash}  README.md\n' * 6)
        mod.PACKET_DIR = packet
        mod.MANIFEST_PATH = packet / 'MANIFEST.sha256'
        try:
            mod.check_manifest()
        except Exception as e:
            assert 'Duplicate' in str(e) or 'file set mismatch' in str(e), e
        else:
            raise AssertionError('manifest omitting records.json was accepted')
    print('PASS manifest set mismatch rejected')


if __name__ == '__main__':
    main()
