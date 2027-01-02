"""Apply the bounded receiver probe only to the copied Tokio tree."""
from pathlib import Path
import sys
import textwrap

sync = Path(sys.argv[1]) / "src/sync"
if not (sync.parts[0] == "work"):
    raise AssertionError()
queue = sync / "mpsc"


def replace(path, old, new):
    s = path.read_text()
    if not (s.count(old) == 1):
        raise AssertionError()
    path.write_text(s.replace(old, new))


def annotate(path, signature, hint, indent="    "):
    replace(path, signature, f"#[inline({hint})]\n{indent}{signature}")


annotate(sync / "batch_semaphore.rs", "pub(crate) fn close(&self) {", "never")
chan = queue / "chan.rs"
signature = "impl<T, S: Semaphore> Drop for Rx<T, S> {\n"
replace(chan, signature, signature + "    #[inline(never)]\n")
annotate(chan, "fn drain(&mut self) {", "always", " " * 16)
if sys.argv[2] != "plain":
    old = """                    while let Some(Value(_)) = self.list.pop(self.tx) {
                        self.sem.add_permit();
                    }
"""
    replace(chan, old, textwrap.indent(Path(__file__).with_name("drain.rs").read_text(), " " * 20))
    annotate(queue / "list.rs", "pub(crate) fn pop(", "always")
    with (queue / "list.rs").open("a") as file:
        file.write("""
impl<T> Rx<T> {
    #[inline(never)]
    pub(crate) fn pop_for_drop(&mut self, tx: &Tx<T>) -> std::mem::ManuallyDrop<Option<block::Read<T>>> {
        std::mem::ManuallyDrop::new(self.pop(tx))
    }
}
""")

with (queue / "mod.rs").open("a") as file:
    method = "pop" if sys.argv[2] == "plain" else "pop_for_drop"
    file.write("""
#[doc(hidden)]
pub fn queue_pop<T>() -> *const () { list::Rx::<T>::METHOD as *const () }
pub fn channel_drop<T>() -> *const () {
    std::ptr::drop_in_place::<chan::Chan<T, bounded::Semaphore>> as *const ()
}
pub fn read_drop<T>() -> *const () {
    std::ptr::drop_in_place::<Option<block::Read<T>>> as *const ()
}
""".replace("METHOD", method))
