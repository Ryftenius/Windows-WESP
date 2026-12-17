#pragma once

#include "watch.hpp"
#include <variant>
#include <vector>

namespace edr
{
// Take a copy of the evidence while WESP still owns the notification.
// Delay JSON encoding and output until the session disconnects.
struct PriorWrite
{
    UINT64 sequence;
    wesp::Id requestorPid;
    UINT64 length;
    UINT64 observedGapMs;
};

struct Image
{
    wesp::Execution subject;
    std::optional<PriorWrite> prior;
};

using Evidence = std::variant<wesp::Registry, wesp::Handle, wesp::File, Image>;

struct Finding
{
    SYSTEMTIME receivedUtc;
    wesp::Context context;
    Evidence evidence;
};

class Report
{
    static constexpr size_t capacity = 128;
    std::vector<Finding> findings;
    size_t overflow{};

  public:
    size_t unclassified{};
    size_t historyEvictions{};

    Report()
    {
        findings.reserve(capacity);
    }

    template <class T> void add(const wesp::Context &context, const T &evidence)
    {
        if (findings.size() == capacity)
        {
            ++overflow;
            return;
        }
        SYSTEMTIME receivedUtc{};
        GetSystemTime(&receivedUtc);
        findings.push_back({receivedUtc, context, evidence});
    }

    void write() const;
    bool incomplete() const
    {
        return overflow || unclassified || historyEvictions;
    }
};

void autoruns(wesp::Watch &watch, Report &report);
void sensorAccess(wesp::Watch &watch, Report &report);
void protectedFile(wesp::Watch &watch, Report &report, std::wstring path);
void imageWatch(wesp::Watch &watch, Report &report, std::wstring directory);
} // namespace edr
