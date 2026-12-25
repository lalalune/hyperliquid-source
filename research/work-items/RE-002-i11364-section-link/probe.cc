// Independent MIT probe: a table without type entries, and one with a type table.
#include <exception>
void step(int);
struct Guard { ~Guard() { step(1); } };
void cleanup() { Guard guard; step(2); }
void catches() { try { step(3); } catch (const std::exception &) { step(4); } }
