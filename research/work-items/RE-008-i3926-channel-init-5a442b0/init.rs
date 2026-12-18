// MIT. Keep the real message layout and a separate payload destructor.
use std::mem::ManuallyDrop;
#[repr(transparent)]
struct Entry<T>(ManuallyDrop<T>);
impl<T> Drop for Entry<T> {
    // SAFETY: the only field is manually dropped and this destructor takes it once.
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { drop(ManuallyDrop::take(&mut self.0)) }
    }
}
fn main() {
    users();
    channel_users();
    black_box(mpsc::unbounded_channel::<Entry<Task>> as fn() -> _);
    black_box(mpsc::unbounded_channel::<Entry<Stored>> as fn() -> _);
}
