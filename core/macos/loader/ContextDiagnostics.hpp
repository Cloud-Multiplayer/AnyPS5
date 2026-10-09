#pragma once

#include <cstdint>

namespace ContextDiagnostics {

struct Snapshot {
    std::uintptr_t thread;
    std::uintptr_t pc;
    std::uintptr_t sp;
    std::uintptr_t fp;
};

void Install();
bool Requested();
bool Read(Snapshot& snapshot);

}
