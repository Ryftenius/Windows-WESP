#include "edr.hpp"
#include <deque>
#include <memory>
#include <stdexcept>

namespace edr
{
namespace
{
using Clock = std::chrono::steady_clock;
using Path = std::wstring_view;

constexpr bool validPath(Path path)
{
    if (!path.starts_with(L"\\Device\\") || path.size() > 4096 || path.find_first_of(L"/*?") != Path::npos ||
        path.find(L'\0') != Path::npos)
        return false;
    path.remove_prefix(8);
    if (path.find(L'\\') == Path::npos)
        return false;
    for (;;)
    {
        const auto end = path.find(L'\\');
        const auto part = path.substr(0, end);
        if (part.empty() || part == L"." || part == L"..")
            return false;
        if (end == Path::npos)
            return true;
        path.remove_prefix(end + 1);
    }
}

constexpr bool below(Path directory, Path path)
{
    // Use exact NT spelling, including case. Avoid merging names on a
    // case-sensitive volume or matching a sibling with the same prefix.
    return path.starts_with(directory) && path.size() > directory.size() + 1 &&
           path[directory.size()] == L'\\';
}

static_assert(validPath(L"\\Device\\Volume\\Inbox\\report.docx"));
static_assert(!validPath(L"\\Device\\Volume\\Inbox\\..\\Other"));
static_assert(!validPath(L"C:\\Inbox"));
static_assert(below(L"\\Device\\Volume\\Inbox", L"\\Device\\Volume\\Inbox\\a.dll"));
static_assert(!below(L"\\Device\\Volume\\Inbox", L"\\Device\\Volume\\InboxOld\\a.dll"));

constexpr bool precedes(Path writePath, UINT64 writeId, Path imagePath, UINT64 imageId)
{
    return writeId < imageId && writePath == imagePath;
}

static_assert(precedes(L"\\Device\\Volume\\a", 1, L"\\Device\\Volume\\a", 2));
static_assert(!precedes(L"\\Device\\Volume\\a", 2, L"\\Device\\Volume\\a", 2));
static_assert(!precedes(L"\\Device\\Volume\\a", 3, L"\\Device\\Volume\\a", 2));
static_assert(!precedes(L"\\Device\\Volume\\a", 1, L"\\Device\\Volume\\b", 2));

struct Write
{
    Clock::time_point received;
    UINT64 sequence;
    std::wstring path;
    wesp::Id requestorPid;
    UINT64 length;
};

class RecentWrites
{
    std::deque<Write> history;
    static constexpr size_t capacity = 128;
    static constexpr auto window = std::chrono::seconds{15};

    void expire(Clock::time_point now)
    {
        while (!history.empty() && now - history.front().received > window)
            history.pop_front();
    }

  public:
    void remember(const wesp::Context &context, const wesp::File &file, Report &report)
    {
        const auto now = Clock::now();
        expire(now);
        if (history.size() == capacity)
        {
            history.pop_front();
            ++report.historyEvictions;
        }
        history.push_back({now, context.sequence, *file.path.value, file.requestorPid, *file.length});
    }

    std::optional<PriorWrite> latest(Path path, UINT64 sequence)
    {
        const auto now = Clock::now();
        expire(now);
        // Event IDs establish order. Receipt time only bounds local retention.
        for (auto it = history.rbegin(); it != history.rend(); ++it)
        {
            if (!precedes(it->path, it->sequence, path, sequence))
                continue;
            auto gap = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->received);
            return PriorWrite{it->sequence, it->requestorPid, it->length, static_cast<UINT64>(gap.count())};
        }
        return std::nullopt;
    }
};

bool usable(const wesp::File &file, Report &report)
{
    if (!file.path.value || !file.length)
    {
        ++report.unclassified;
        return false;
    }
    return *file.length > 0;
}
} // namespace

void protectedFile(wesp::Watch &watch, Report &report, std::wstring path)
{
    if (!validPath(path))
        throw std::invalid_argument("supply one exact NT file path");
    watch.onFileWrite(
        [path = std::move(path), &report](const wesp::Context &context, const wesp::File &file) {
            if (usable(file, report) && *file.path.value == path)
                report.add(context, file);
        });
}

void imageWatch(wesp::Watch &watch, Report &report, std::wstring directory)
{
    if (!validPath(directory))
        throw std::invalid_argument("supply an NT directory without a trailing slash");
    // All three callbacks share the same serialized Watch session.
    auto writes = std::make_shared<RecentWrites>();
    watch.onFileWrite([directory, writes, &report](const wesp::Context &context, const wesp::File &file) {
        if (usable(file, report) && below(directory, *file.path.value))
            writes->remember(context, file, report);
    });

    auto image = [directory, writes, &report](const wesp::Context &context, const wesp::Execution &subject) {
        if (!subject.image.value)
        {
            ++report.unclassified;
            return;
        }
        if (!below(directory, *subject.image.value))
            return;
        // A matching path is a triage lead. Rename or replacement can change
        // the file identity between the two events.
        report.add(context, Image{subject, writes->latest(*subject.image.value, context.sequence)});
    };
    watch.onProcessCreate(image).onImageLoad(image);
}
} // namespace edr
