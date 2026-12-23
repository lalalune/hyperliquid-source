#include <memory>
using Base = std::_Sp_counted_base<__gnu_cxx::_S_atomic>;
auto release = &Base::_M_release;
#ifdef SECOND
struct Other final : Base {
    void _M_dispose() noexcept override {}
    void _M_destroy() noexcept override {}
    void* _M_get_deleter(const std::type_info&) noexcept override {return nullptr;}
};
Base* make_other() { return new Other; }
#endif
