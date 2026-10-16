#ifndef CORE_SHADER_RECOMPILIER_OPTIMIZATION_INCLUDE_OPTIMIZATION_HOSTINTERPOLATIONCHECKER_HPP
#define CORE_SHADER_RECOMPILIER_OPTIMIZATION_INCLUDE_OPTIMIZATION_HOSTINTERPOLATIONCHECKER_HPP

#include "IntermediateRepresentation/IrProgram.hpp"
#include "Optimization/ShaderStageInputInfo.hpp"

namespace ShaderRecompiler {

class HostInterpolationChecker {
public:
    // rawBarycentrics: the target reads the barycentric built-ins without per-vertex attributes, so I/J
    // reads left after the interpolations are lowered may stay.
    [[nodiscard]] bool Lower(IrProgram& program, const ShaderPixelInputInfo& pixel, bool rawBarycentrics = false) const;
};

}

#endif
