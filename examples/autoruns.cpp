#include "edr.hpp"

namespace edr
{
namespace
{
using Path = std::wstring_view;

// Only the fixed, ASCII portions of the registry policy need case folding.
constexpr wchar_t fold(wchar_t c)
{
    return c >= L'A' && c <= L'Z' ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

constexpr bool consume(Path &path, Path prefix)
{
    if (path.size() < prefix.size())
        return false;
    for (size_t i = 0; i < prefix.size(); ++i)
        if (fold(path[i]) != prefix[i])
            return false;
    path.remove_prefix(prefix.size());
    return true;
}

constexpr bool isAutorun(Path key)
{
    if (consume(key, L"\\registry\\user\\"))
    {
        const auto end = key.find(L'\\');
        if (end == Path::npos)
            return false;
        auto hive = key.substr(0, end);
        if (!consume(hive, L"s-1-") || hive.empty() || hive.front() == L'-' || hive.back() == L'-' ||
            hive.find_first_not_of(L"0123456789-") != Path::npos || hive.find(L"--") != Path::npos)
            return false;
        key.remove_prefix(end + 1);
    }
    else if (!consume(key, L"\\registry\\machine\\"))
        return false;

    if (!consume(key, L"software\\"))
        return false;
    consume(key, L"wow6432node\\");
    if (!consume(key, L"microsoft\\windows\\currentversion\\run"))
        return false;
    return key.empty() || (consume(key, L"once") && key.empty());
}

static_assert(isAutorun(L"\\REGISTRY\\MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
static_assert(isAutorun(
    L"\\Registry\\User\\S-1-5-21-7\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce"));
static_assert(!isAutorun(L"\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx"));
static_assert(
    !isAutorun(L"\\Registry\\User\\S-1-5-21-7_Classes\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
static_assert(!isAutorun(L"\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Child"));
} // namespace

void autoruns(wesp::Watch &watch, Report &report)
{
    // The key and value identify the requested change. The event does not
    // establish that the value changed or that a program ran at next logon.
    auto changed = [&report](const wesp::Context &context, const wesp::Registry &change) {
        if (!change.key.value)
        {
            ++report.unclassified;
            return;
        }
        if (isAutorun(*change.key.value))
            report.add(context, change);
    };
    watch.onRegistryValueSet(changed).onRegistryValueDelete(changed);
}
} // namespace edr
