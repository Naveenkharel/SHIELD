#ifndef SHIELD_VERBOSE_H
#define SHIELD_VERBOSE_H
#include <cstdlib>
#include <iostream>
namespace ns3 {
// True only if the environment variable SHIELD_VERBOSE is set.
inline bool ShieldVerbose()
{
    static const bool v = (std::getenv("SHIELD_VERBOSE") != nullptr);
    return v;
}
// Stream that prints only when SHIELD_VERBOSE is set; otherwise discards.
inline std::ostream& ShieldOut()
{
    static std::ostream nullStream(nullptr);   // badbit set: output is discarded
    return ShieldVerbose() ? std::cout : nullStream;
}
} // namespace ns3
#endif
