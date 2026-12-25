use core::panic::Location as L; #[track_caller] fn a() -> &'static L<'static> { L::caller() } #[inline(never)] pub fn all() -> [&'static L<'static>; 56] { [



















    a(),
           a(),



             a(),






























    a(),
                        a(),























                a(),
                 a(),



                a(),



        a(),       a(),
        a(), a(),





        a(), a(),



        a(), a(),





             a(),



                        a(),



                        a(),
                 a(),



                        a(),
                 a(),







                        a(),
        a(),







        a(),

        a(),

        a(),





















                                              a(),













                    a(),

























                                                                                       a(),
                                                                      a(),







                                                       a(),



























            a(),







































                                                                                                          a(),



                                                      a(),


                        a(),
































                                                              a(),























                                                                 a(),



                                                                       a(),

                                                     a(),


                                                                                    a(),



                                                                                    a(),







        a(),







                       a(),
        a(),                      a(),





















            a(),






                                                                                                a(),





                a(),
































                a(),                      a(),

                                                       a(),






                a(),







































                    a(),                                     a(),
         a(),
] }
