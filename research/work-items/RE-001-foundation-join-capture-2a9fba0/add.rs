macro_rules! retain {
    ($ty:ident,$keep:ident) => {
        #[derive(Clone)]
        pub struct $ty(pub Vec<String>);
        pub fn $keep(a: &mut Arc<$ty>) {
            std::hint::black_box(Arc::make_mut(a));
        }
    };
}
retain!(Queue, keep_queue);
retain!(Count, keep_count);
retain!(Context, keep_context);
retain!(Left, keep_left);
retain!(Right, keep_right);
