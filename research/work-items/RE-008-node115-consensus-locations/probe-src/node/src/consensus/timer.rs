use core::panic::Location as L; #[inline(never)] pub fn all() -> [&'static L<'static>; 2] { [















                             L::caller(),





                                                                                         L::caller(),
] }
