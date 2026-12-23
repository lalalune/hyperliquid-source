use core::panic::Location as L; #[inline(never)] pub fn all() -> [&'static L<'static>; 5] { [



























                L::caller(),















                        L::caller(),






                    L::caller(),








            L::caller(),






                                                                 L::caller(),
] }
