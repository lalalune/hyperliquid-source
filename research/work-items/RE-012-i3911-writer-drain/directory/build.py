"""Compile the directory path in the same link as the delay report. No driver execution."""
from pathlib import Path
import runpy

drop = runpy.run_path(str(Path(__file__).resolve().parents[1]/'drop/build.py'))


def exported(src, out):
    path = out/'record_writer.rs'
    assert not path.is_symlink()
    text = (src/path.name).read_text(encoding="utf-8")
    assert text.count('fn is_dir(') == 1
    path.write_text(text.replace('fn is_dir(', 'pub fn is_dir('), encoding="utf-8")


def retained(src, out):
    exported(src, out)
    with (out/'record_writer.rs').open('a') as writer:
        writer.write("""
#[inline(never)]
pub fn dir_roots() {
    std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
    std::hint::black_box(anyhow::__private::format_err as *const ());
}
""")
    location = out/'location.rs'
    location.write_text(location.read_text(encoding="utf-8").replace(
        'pub fn io_roots() {', 'pub fn io_roots() {\n    node115_base::record_writer::dir_roots();'), encoding="utf-8")


if __name__ == '__main__':
    net = drop['unified']['seconds']['single_unit']()
    for suffix in ('a', 'b'):
        drop['build']('report-dir-'+suffix, net, prepare_dirs=retained)
    drop['build']('report-dir-control', net, prepare_dirs=exported)
