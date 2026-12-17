#include "observer.hpp"
#include <combaseapi.h>
#include <format>
#include <iostream>
#include <stdexcept>

namespace
{
using namespace wesp;

std::string error(HRESULT hr)
{
    return std::format("<unavailable 0x{:08X}>", static_cast<UINT32>(hr));
}
std::string show(const Id &id)
{
    return id.value ? std::to_string(*id.value) : error(id.status);
}

// Emit one ASCII line per event. Escape control characters, unpaired surrogates
// and other non-ASCII code units without relying on the console code page.
std::string show(const Name &name)
{
    if (!name.value)
        return error(name.status);
    std::string out = "\"";
    for (const wchar_t ch : *name.value)
    {
        if (ch < 32 || ch > 126)
            out += std::format("\\u{:04X}", static_cast<unsigned>(ch));
        else
        {
            if (ch == L'"' || ch == L'\\')
                out += '\\';
            out += static_cast<char>(ch);
        }
    }
    return out + '"';
}

std::string prefix(const Context &c)
{
    wchar_t buffer[39]{};
    if (!StringFromGUID2(c.rule, buffer, 39))
        throw std::runtime_error("invalid rule identifier");
    std::string rule;
    for (wchar_t ch : buffer)
        if (ch)
            rule += static_cast<char>(ch);
    return std::format("#{} {} rule={} flags={:#x} current.pid={} current.tid={}", c.sequence, label(c.event),
                       rule, c.flags, show(c.currentPid), show(c.currentTid));
}

void execution(const Context &c, const Execution &event)
{
    std::cout << prefix(c) << " subject.pid=" << show(event.subjectPid);
    if (c.event <= Event::threadExit)
        std::cout << " subject.tid=" << show(event.subjectTid);
    if (c.event == Event::imageLoad || c.event == Event::processCreate)
        std::cout << " image=" << show(event.image);
    if (event.imageSize)
        std::cout << " image.bytes=" << *event.imageSize;
    std::cout << '\n';
}

void registry(const Context &c, const Registry &event)
{
    std::cout << prefix(c) << " key=" << show(event.key);
    if (event.desiredAccess)
        std::cout << std::format(" requested={:#x}", *event.desiredAccess);
    if (c.event == Event::keyRename)
        std::cout << " new.name=" << show(event.valueOrNewName);
    if (c.event == Event::valueSet || c.event == Event::valueDelete)
        std::cout << " value=" << show(event.valueOrNewName);
    std::cout << '\n';
}

void object(const Context &c, const Handle &event)
{
    std::cout << prefix(c);
    if (event.type == Target::desktop)
        std::cout << " target=desktop";
    else
        std::cout << (event.type == Target::thread ? " target.tid=" : " target.pid=")
                  << show(event.subjectId);
    if (c.event == Event::handleDuplicate)
        std::cout << " source.pid=" << show(event.sourcePid)
                  << " destination.pid=" << show(event.destinationPid);
    std::cout << std::format(" kernel={} desired={:#x} original={:#x}\n", event.kernel, event.desiredAccess,
                             event.originalAccess);
}

void io(const Context &c, const File &event)
{
    std::cout << prefix(c)
              << std::format(" requestor.pid={} path={} kernel={} io.flags={:#x} irp.flags={:#x}",
                             show(event.requestorPid), show(event.path), event.kernelRequest, event.ioFlags,
                             event.irpFlags);
    if (event.desiredAccess)
        std::cout << std::format(" requested={:#x}", *event.desiredAccess);
    if (event.offset && event.length)
        std::cout << " offset=" << *event.offset << " length=" << *event.length;
    std::cout << '\n';
}

UINT32 positive(std::wstring_view text, UINT32 maximum)
{
    UINT32 value{};
    if (text.empty() || text.size() > 6)
        throw std::invalid_argument("invalid numeric argument");
    for (auto ch : text)
    {
        if (ch < L'0' || ch > L'9')
            throw std::invalid_argument("expected decimal digits");
        value = value * 10 + static_cast<UINT32>(ch - L'0');
    }
    if (!value || value > maximum)
        throw std::invalid_argument("capture limit out of range");
    return value;
}
} // namespace

int wmain(int argc, wchar_t **argv)
try
{
    using namespace wesp;
    if (argc == 1 || std::wstring_view(argv[1]) == L"--help")
    {
        std::cout
            << "WespObserver observe {GUID} [ps|registry|object|io|all] [seconds] [count]\n"
               "WespObserver register {GUID} \"client name\" altitude  (persistent)\n"
               "Defaults: ps, 10 seconds, 100 notifications. Maximum: 300 seconds, 100000 notifications.\n";
        return 0;
    }
    GUID client{};
    if (argc < 3 || std::wstring_view(argv[2]).size() != 38 || FAILED(IIDFromString(argv[2], &client)))
        throw std::invalid_argument("provide a braced client GUID");
    const std::wstring_view mode(argv[1]);
    if (mode == L"register" && argc == 5)
    {
        registerClient(client, argv[3], argv[4]);
        std::clog << "persistent client registered\n";
        return 0;
    }
    if (mode != L"observe" || argc > 6)
        throw std::invalid_argument("invalid arguments, see --help");
    const std::wstring_view group = argc > 3 ? argv[3] : L"ps";
    Callbacks callbacks;
    if (group == L"ps" || group == L"all")
        callbacks.ps = execution;
    if (group == L"registry" || group == L"all")
        callbacks.registry = registry;
    if (group == L"object" || group == L"all")
        callbacks.object = object;
    if (group == L"io" || group == L"all")
        callbacks.io = io;
    Limits limits;
    if (argc > 4)
        limits.duration = std::chrono::seconds(positive(argv[4], 300));
    if (argc > 5)
        limits.notifications = positive(argv[5], 100000);
    std::cout.exceptions(std::ios::failbit | std::ios::badbit);
    observe(client, callbacks, limits);
    std::cout.flush();
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "WespObserver: " << e.what() << '\n';
    return 1;
}
