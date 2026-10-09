#include "ContextDiagnostics.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <pthread.h>
#include <signal.h>

static void Require(bool condition) { if (!condition) std::abort(); }

int main() {
    ContextDiagnostics::Install();
    flockfile(stderr);
    errno = EDOM;
    Require(raise(SIGUSR1) == 0);
    Require(errno == EDOM);
    ContextDiagnostics::Snapshot snapshot{};
    Require(ContextDiagnostics::Read(snapshot));
    Require(snapshot.thread == reinterpret_cast<std::uintptr_t>(pthread_self()));
    Require(snapshot.pc != 0 && snapshot.sp != 0);
    Require(raise(SIGINFO) == 0);
    Require(ContextDiagnostics::Requested());
    Require(!ContextDiagnostics::Requested());
    for (int i = 0; i < 10000; ++i) Require(raise(SIGUSR1) == 0);
    int count = 0;
    while (ContextDiagnostics::Read(snapshot)) {
        Require(snapshot.pc != 0 && snapshot.sp != 0);
        ++count;
    }
    Require(count > 0 && count < 10000);
    funlockfile(stderr);
}
