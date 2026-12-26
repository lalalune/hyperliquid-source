"""RE-011-i3921-info-api-web-data2-wave3-115 verify.py must reject a MANIFEST that omits packet files."""
import hashlib, importlib.util, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-011-i3921-info-api-web-data2-wave3-115'


def main():
    spec = importlib.util.spec_from_file_location('verify_0734', PACKET / 'verify.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with tempfile.TemporaryDirectory() as td:
        packet = Path(td)
        (packet / 'README.md').write_text('x\n')
        (packet / 'comparison.json').write_text('{}\n')
        readme_hash = hashlib.sha256(b'x\n').hexdigest()
        # Manifest lists only README.md; comparison.json is a packet file it omits.
        (packet / 'MANIFEST.sha256').write_text(f'{readme_hash}  README.md\n')
        mod.PACKET_DIR = packet
        mod.MANIFEST_PATH = packet / 'MANIFEST.sha256'
        try:
            mod.verify_manifest()
        except Exception as e:
            assert 'file set mismatch' in str(e), e
        else:
            raise AssertionError('manifest omitting comparison.json was accepted')
    print('PASS manifest set mismatch rejected')


if __name__ == '__main__':
    main()
