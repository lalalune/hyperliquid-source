// Additional monomorphizations following RE-002-node115-vendored-p16-json-readers.
type Reader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
trait IoDrops {
    fn one<T>(&mut self, e: std::io::Error);
    fn two<T>(&mut self, e: [std::io::Error; 2]);
}
impl IoDrops for Reader {
    #[inline(never)]
    fn one<T>(&mut self, e: std::io::Error) {
        std::hint::black_box(size_of::<T>());
        drop(e)
    }
    #[inline(never)]
    fn two<T>(&mut self, e: [std::io::Error; 2]) {
        std::hint::black_box(size_of::<T>());
        drop(e)
    }
}
#[inline(never)]
fn keep_errors() {
    std::hint::black_box([
        Reader::one::<u8> as *const (),
        Reader::two::<u8> as *const (),
    ]);
}
