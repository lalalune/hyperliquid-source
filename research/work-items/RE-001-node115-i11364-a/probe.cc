extern void visit();
extern void release() noexcept;

struct Guard {
    ~Guard() { release(); }
};

void scoped_visit() {
    Guard guard;
    visit();
}
