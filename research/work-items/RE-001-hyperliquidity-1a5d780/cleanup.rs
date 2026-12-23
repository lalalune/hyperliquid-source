// Extra codegen users adapted from the RE-008 state harness. No calls
// to these methods occur. Keep ownership explicit in the function types.
type JsonReader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
trait DropsIoError {
    fn one<T>(&mut self, error: std::io::Error);
    fn two<T>(&mut self, errors: [std::io::Error; 2]);
}
impl DropsIoError for JsonReader {
    #[inline(never)]
    fn one<T>(&mut self, error: std::io::Error) {
        std::hint::black_box(size_of::<T>());
        drop(error)
    }
    #[inline(never)]
    fn two<T>(&mut self, errors: [std::io::Error; 2]) {
        std::hint::black_box(size_of::<T>());
        drop(errors)
    }
}
#[inline(never)]
pub fn io_error_users() {
    std::hint::black_box([
        <JsonReader as DropsIoError>::one::<u8> as *const (),
        <JsonReader as DropsIoError>::two::<u8> as *const (),
    ]);
}
