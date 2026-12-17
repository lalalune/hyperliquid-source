    def_wa_str_pp_i!(wa_str_ro, qa_str_ro, String, RO, 52, ReqCtxPP);
    #[inline(never)]
    pub fn ob_str<'a>(req: String, this: &'a AbciStateInfoHandler, ctx: ReqCtxPP) -> Pin<Box<dyn Future<Output = RO> + Send + 'a>> {
        Box::pin(async move {
            if let ::core::option::Option::Some(__ret) = ::core::option::Option::None::<RO> {
                #[allow(unreachable_code)]
                return __ret;
            }
            let req = req;
            let __self = this;
            let ctx = ctx;
            let __ret: RO = {
                if req.len() > 100 { return RO::V344; }
                Self::wa_str_ro(req, __self, ctx).await
            };
            #[allow(unreachable_code)]
            __ret
        })
    }
