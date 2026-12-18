fn main() {
    users();
    channel_users();
    black_box(std::ptr::drop_in_place::<mpsc::UnboundedReceiver<Task>> as unsafe fn(_));
    black_box(std::ptr::drop_in_place::<Task> as unsafe fn(_));
}
