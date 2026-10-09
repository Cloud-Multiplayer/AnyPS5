#include "ImportTrace.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>
#include <thread>

static void Require(bool condition) { if (!condition) std::abort(); }

static std::uint64_t Integers(std::uint64_t a, std::uint64_t b, std::uint64_t c, std::uint64_t d,
    std::uint64_t e, std::uint64_t f, std::uint64_t g, std::uint64_t h) {
    Require(errno == EDOM);
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

static double Floats(double a, double b, double c, double d, double e, double f, double g, double h) {
    Require(errno == EDOM);
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

int main(int argc, char** argv) {
    Require(argc == 2);
    setenv("APS5_LOADER_TRACE_LIMIT", "2", 1);
    setenv("APS5_LOADER_TRACE_FILE", argv[1], 1);
    const auto integers = reinterpret_cast<decltype(&Integers)>(ImportTrace::Create("integers", reinterpret_cast<void*>(&Integers)));
    const auto floats = reinterpret_cast<decltype(&Floats)>(ImportTrace::Create("floats", reinterpret_cast<void*>(&Floats)));
    flockfile(stderr);
    std::thread worker([&] {
        errno = EDOM;
        Require(integers(1, 2, 3, 4, 5, 6, 7, 8) == 204);
        Require(errno == EDOM);
        Require(floats(1.25, 2.25, 3.25, 4.25, 5.25, 6.25, 7.25, 8.25) == 213);
        Require(errno == EDOM);
        for (int i = 0; i < 1000; ++i) Require(integers(1, 2, 3, 4, 5, 6, 7, 8) == 204);
    });
    worker.join();
    funlockfile(stderr);
    std::ifstream log(argv[1]);
    std::string line;
    int count = 0;
    while (std::getline(log, line)) {
        Require(line.starts_with("[call 0x"));
        Require(line.find("caller=0x") != std::string::npos);
        ++count;
    }
    Require(count == 2);
}
