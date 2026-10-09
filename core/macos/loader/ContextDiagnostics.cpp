#include "ContextDiagnostics.hpp"

#include <atomic>
#include <cerrno>
#include <climits>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdexcept>
#include <sys/ucontext.h>
#include <unistd.h>

namespace ContextDiagnostics {
namespace {

int pipeEnds[2] = {-1, -1};
std::atomic<bool> requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);
static_assert(sizeof(Snapshot) <= PIPE_BUF);

void Capture(int, siginfo_t*, void* context) {
    const int savedErrno = errno;
    const auto& state = static_cast<ucontext_t*>(context)->uc_mcontext->__ss;
    const Snapshot snapshot{reinterpret_cast<std::uintptr_t>(pthread_self()), state.__rip, state.__rsp, state.__rbp};
    const auto result = write(pipeEnds[1], &snapshot, sizeof(snapshot));
    (void)result;
    errno = savedErrno;
}

void Request(int) {
    requested.store(true, std::memory_order_relaxed);
}

}

void Install() {
    if (pipe(pipeEnds) != 0) throw std::runtime_error("cannot create the context diagnostics pipe");
    for (const int fd : pipeEnds) {
        if (fcntl(fd, F_SETFL, O_NONBLOCK) == -1 || fcntl(fd, F_SETFD, FD_CLOEXEC) == -1) {
            close(pipeEnds[0]);
            close(pipeEnds[1]);
            throw std::runtime_error("cannot configure the context diagnostics pipe");
        }
    }
    struct sigaction capture {};
    capture.sa_sigaction = &Capture;
    capture.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&capture.sa_mask);
    struct sigaction previous {};
    if (sigaction(SIGUSR1, &capture, &previous) != 0) throw std::runtime_error("cannot install the context diagnostics signal");
    struct sigaction request {};
    request.sa_handler = &Request;
    request.sa_flags = SA_RESTART;
    sigemptyset(&request.sa_mask);
    if (sigaction(SIGINFO, &request, nullptr) != 0) {
        sigaction(SIGUSR1, &previous, nullptr);
        throw std::runtime_error("cannot install the context diagnostics request signal");
    }
}

bool Requested() {
    return requested.exchange(false, std::memory_order_relaxed);
}

bool Read(Snapshot& snapshot) {
    return read(pipeEnds[0], &snapshot, sizeof(snapshot)) == sizeof(snapshot);
}

}
