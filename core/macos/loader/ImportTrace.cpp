#include "ImportTrace.hpp"

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <pthread.h>
#include <stdexcept>
#include <sys/mman.h>
#include <unistd.h>

namespace {
std::atomic<std::uint64_t> traceCount{0};
std::uint64_t traceLimit = 10000;
int traceFd = STDERR_FILENO;
static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
}

struct TraceRecord {
    void* target;
    const char* name;
};
extern "C" void Aps5TraceEntry();
extern "C" void Aps5TraceLog(const TraceRecord* record, std::uint64_t first, std::uint64_t second, std::uint64_t third, std::uint64_t fourth, std::uintptr_t caller) {
    const int savedErrno = errno;
    const auto index = traceCount.fetch_add(1, std::memory_order_relaxed);
    if (index < traceLimit) {
        char line[1024];
        char* cursor = line;
        const auto append = [&](const char* value, std::size_t limit) {
            for (std::size_t i = 0; i < limit && value[i] != '\0'; ++i) *cursor++ = value[i];
        };
        const auto hex = [&](std::uint64_t value) {
            append("0x", 2);
            bool significant = false;
            for (int shift = 60; shift >= 0; shift -= 4) {
                const auto digit = static_cast<unsigned>((value >> shift) & 15);
                if (digit != 0 || significant || shift == 0) {
                    *cursor++ = "0123456789abcdef"[digit];
                    significant = true;
                }
            }
        };
        append("[call ", 6);
        hex(reinterpret_cast<std::uintptr_t>(pthread_self()));
        append("] ", 2);
        append(record->name, 192);
        *cursor++ = '(';
        const std::uint64_t arguments[]{first, second, third, fourth};
        for (std::size_t i = 0; i < 4; ++i) {
            if (i != 0) append(", ", 2);
            hex(arguments[i]);
        }
        append(") caller=", 9);
        hex(caller);
        // APS5_LOADER_TRACE_STACK=<frames>: the guest's return addresses above the caller, read through the
        // frame pointer chain while it stays inside this thread's stack.
        static const int stackFrames = std::getenv("APS5_LOADER_TRACE_STACK") != nullptr ? std::atoi(std::getenv("APS5_LOADER_TRACE_STACK")) : 0;
        if (stackFrames > 0) {
            const auto top = reinterpret_cast<std::uintptr_t>(pthread_get_stackaddr_np(pthread_self()));
            const auto bottom = top - pthread_get_stacksize_np(pthread_self());
            // The entry stub saved the guest's frame pointer in the frame that called this function.
            auto frame = *static_cast<const std::uintptr_t*>(__builtin_frame_address(1));
            append(" stack=", 7);
            for (int depth = 0; depth < stackFrames && depth < 24; ++depth) {
                if (frame < bottom || frame + 16 > top || (frame & 7) != 0) break;
                const auto* words = reinterpret_cast<const std::uintptr_t*>(frame);
                if (depth != 0) *cursor++ = ',';
                hex(words[1]);
                if (words[0] <= frame) break;
                frame = words[0];
            }
        }
        *cursor++ = '\n';
        const auto result = write(traceFd, line, static_cast<std::size_t>(cursor - line));
        (void)result;
    }
    errno = savedErrno;
}
asm(".text\n"
    ".globl _Aps5TraceEntry\n"
    "_Aps5TraceEntry:\n"
    "    pushq %rbp\n"
    "    movq %rsp, %rbp\n"
    "    pushq %rdi\n"
    "    pushq %rsi\n"
    "    pushq %rdx\n"
    "    pushq %rcx\n"
    "    pushq %r8\n"
    "    pushq %r9\n"
    "    pushq %rax\n"
    "    pushq %r11\n"
    "    pushq %r10\n"
    "    pushq %r10\n"
    "    subq $0x80, %rsp\n"
    "    movdqu %xmm0, 0x00(%rsp)\n"
    "    movdqu %xmm1, 0x10(%rsp)\n"
    "    movdqu %xmm2, 0x20(%rsp)\n"
    "    movdqu %xmm3, 0x30(%rsp)\n"
    "    movdqu %xmm4, 0x40(%rsp)\n"
    "    movdqu %xmm5, 0x50(%rsp)\n"
    "    movdqu %xmm6, 0x60(%rsp)\n"
    "    movdqu %xmm7, 0x70(%rsp)\n"
    "    movq %rcx, %r8\n"
    "    movq %rdx, %rcx\n"
    "    movq %rsi, %rdx\n"
    "    movq %rdi, %rsi\n"
    "    movq %r11, %rdi\n"
    "    movq 8(%rbp), %r9\n"
    "    callq _Aps5TraceLog\n"
    "    movdqu 0x00(%rsp), %xmm0\n"
    "    movdqu 0x10(%rsp), %xmm1\n"
    "    movdqu 0x20(%rsp), %xmm2\n"
    "    movdqu 0x30(%rsp), %xmm3\n"
    "    movdqu 0x40(%rsp), %xmm4\n"
    "    movdqu 0x50(%rsp), %xmm5\n"
    "    movdqu 0x60(%rsp), %xmm6\n"
    "    movdqu 0x70(%rsp), %xmm7\n"
    "    addq $0x80, %rsp\n"
    "    popq %r10\n"
    "    popq %r10\n"
    "    popq %r11\n"
    "    popq %rax\n"
    "    popq %r9\n"
    "    popq %r8\n"
    "    popq %rcx\n"
    "    popq %rdx\n"
    "    popq %rsi\n"
    "    popq %rdi\n"
    "    popq %rbp\n"
    "    jmpq *(%r11)\n");

namespace ImportTrace {

void* Create(const std::string& name, void* target) {
    static const bool configured = [] {
        if (const char* limit = std::getenv("APS5_LOADER_TRACE_LIMIT")) {
            char* end = nullptr;
            errno = 0;
            const auto parsed = std::strtoull(limit, &end, 10);
            if (errno != 0 || end == limit || *end != '\0' || *limit == '-') throw std::runtime_error("APS5_LOADER_TRACE_LIMIT must be a nonnegative integer");
            traceLimit = parsed;
        }
        if (const char* path = std::getenv("APS5_LOADER_TRACE_FILE")) {
            traceFd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NONBLOCK | O_CLOEXEC, 0600);
            if (traceFd == -1) throw std::runtime_error("cannot open the import trace file");
        }
        return true;
    }();
    (void)configured;
    static std::uint8_t* page = nullptr;
    static std::size_t used = 0;
    constexpr std::size_t PageBytes = 0x10000, StubBytes = 24;
    if (page == nullptr || used + StubBytes > PageBytes) {
        page = static_cast<std::uint8_t*>(mmap(nullptr, PageBytes, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0));
        if (page == MAP_FAILED) throw std::runtime_error("cannot allocate an import trace stub");
        used = 0;
    }
    auto* code = page + used;
    used += StubBytes;
    const auto record = reinterpret_cast<std::uint64_t>(new TraceRecord{target, strdup(name.c_str())});
    const auto entry = reinterpret_cast<std::uint64_t>(&Aps5TraceEntry);
    code[0] = 0x49;
    code[1] = 0xbb;
    std::memcpy(code + 2, &record, 8);
    code[10] = 0xff;
    code[11] = 0x25;
    std::memset(code + 12, 0, 4);
    std::memcpy(code + 16, &entry, 8);
    return code;
}

}
