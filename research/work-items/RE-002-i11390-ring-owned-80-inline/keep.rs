// Add a consumer of the same deque type alongside the existing rows()
// entry point. Keep this outside the function being compared.
{
    #[cfg(not(no_slice_user))]
    b(VecDeque::<Row>::as_slices as *const ());
}
