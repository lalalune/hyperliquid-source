type JsonReader = serde_json::Deserializer<serde_json::de::StrRead<'static>>;
/// Further users of the io::Error drop next to `Deserializer`, as in RE-002-node115-vendored-p16-json-readers.
trait KeepDrop {
    fn one<T>(&mut self, p: *mut std::io::Error);
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]);
}
#[allow(unsafe_code)]
impl KeepDrop for JsonReader {
    #[inline(never)]
    fn one<T>(&mut self, p: *mut std::io::Error) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
    #[inline(never)]
    fn two<T>(&mut self, p: *mut [std::io::Error; 2]) { std::hint::black_box(size_of::<T>()); unsafe { std::ptr::drop_in_place(p) } }
}
#[inline(never)]
pub fn keep_drop() {
    std::hint::black_box([<JsonReader as KeepDrop>::one::<u8> as *const (), <JsonReader as KeepDrop>::two::<u8> as *const ()]);
}
