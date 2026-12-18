"""Toggle the allocator-api2 feature in a private copy of the wave 8 build."""
from pathlib import Path
import shutil
import sys

out = Path(sys.argv[1])
assert out.resolve().parent == Path('work').resolve()
shutil.copytree('research/work-items/RE-008-alt-exchange-book-records/harness',out/'trial')
manifest = out/'trial/Cargo.toml'
manifest.write_text(manifest.read_text().replace('../../../../src/', '../../../src/'))
lib = out/'trial/l/Cargo.toml'
flag = '"inline-more"'
assert lib.read_text().count(flag)==1
lib.write_text(lib.read_text().replace(flag,flag+', "allocator-api2"'))
shutil.copyfile(Path(__file__).with_name('Cargo.lock'), out/'trial/Cargo.lock')
