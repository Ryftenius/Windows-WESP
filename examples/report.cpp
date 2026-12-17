#include "edr.hpp"
#include <combaseapi.h>
#include <format>
#include <iostream>
#include <stdexcept>

namespace edr
{
namespace
{
template <class T> std::string number(const std::optional<T> &value)
{
    return value ? std::to_string(*value) : "null";
}

// Keep untrusted UTF-16 names on a single JSON line, including embedded NULs.
std::string quote(const wesp::Name &name)
{
    if (!name.value)
        return "null";
    constexpr char hex[] = "0123456789abcdef";
    std::string result = "\"";
    for (const auto c : *name.value)
    {
        if (c < 32 || c > 126)
        {
            result += "\\u";
            for (int shift : {12, 8, 4, 0})
                result += hex[(c >> shift) & 15];
        }
        else
        {
            if (c == L'"' || c == L'\\')
                result += '\\';
            result += static_cast<char>(c);
        }
    }
    return result + '"';
}

void fields(const wesp::Registry &e)
{
    std::cout << R"(,"policy":"autoruns","key":)" << quote(e.key) << R"(,"value_name":)"
              << quote(e.valueOrNewName);
}

void fields(const wesp::Handle &e)
{
    std::cout << R"(,"policy":"sensor-access","target_pid":)" << number(e.subjectId.value)
              << R"(,"source_pid":)" << number(e.sourcePid.value) << R"(,"destination_pid":)"
              << number(e.destinationPid.value) << R"(,"original_access":)" << e.originalAccess
              << R"(,"desired_access":)" << e.desiredAccess;
}

void fields(const wesp::File &e)
{
    std::cout << R"(,"policy":"protected-file","path":)" << quote(e.path) << R"(,"requestor_pid":)"
              << number(e.requestorPid.value) << R"(,"kernel_request":)"
              << (e.kernelRequest ? "true" : "false") << R"(,"offset":)" << number(e.offset)
              << R"(,"requested_bytes":)" << number(e.length);
}

void fields(const Image &e)
{
    std::cout << R"(,"policy":"images","path":)" << quote(e.subject.image) << R"(,"subject_pid":)"
              << number(e.subject.subjectPid.value) << R"(,"image_bytes":)" << number(e.subject.imageSize)
              << R"(,"prior_same_path_write":)";
    if (!e.prior)
    {
        std::cout << "null";
        return;
    }
    std::cout << R"({"event_id":)" << e.prior->sequence << R"(,"requestor_pid":)"
              << number(e.prior->requestorPid.value) << R"(,"requested_bytes":)" << e.prior->length
              << R"(,"receipt_gap_ms":)" << e.prior->observedGapMs << '}';
}
} // namespace

void Report::write() const
{
    for (const auto &[received, context, evidence] : findings)
    {
        wchar_t guid[39]{};
        if (!StringFromGUID2(context.rule, guid, 39))
            throw std::runtime_error("invalid rule ID");
        const auto utc = std::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z", received.wYear,
                                     received.wMonth, received.wDay, received.wHour, received.wMinute,
                                     received.wSecond, received.wMilliseconds);
        std::cout << R"({"received_utc":")" << utc << R"(","event_id":)" << context.sequence
                  << R"(,"event":")" << wesp::label(context.event) << R"(","rule_id":")";
        for (const auto ch : guid)
            if (ch)
                std::cout << static_cast<char>(ch);
        std::cout << R"(","flags":)" << context.flags << R"(,"current_pid":)"
                  << number(context.currentPid.value) << R"(,"current_tid":)"
                  << number(context.currentTid.value);
        std::visit([](const auto &value) { fields(value); }, evidence);
        std::cout << "}\n";
    }
    std::cout.flush();
    std::clog << "reported=" << findings.size() << " omitted=" << overflow << " unclassified=" << unclassified
              << " write_history_evictions=" << historyEvictions << '\n';
}
} // namespace edr
