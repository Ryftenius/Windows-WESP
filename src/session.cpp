#include "events.hpp"
#include "platform.hpp"

#include <algorithm>
#include <combaseapi.h>
#include <cstdio>
#include <iostream>
#include <vector>

namespace wesp
{
namespace
{
using namespace detail;
using namespace std::chrono;
constexpr std::array targets{Target::process, Target::thread, Target::desktop};
constexpr size_t maxRules = [] {
    size_t count = 0;
    for (const auto &spec : catalog)
        count += spec.family == Family::object ? targets.size() : 1;
    return count;
}();

struct Subscription
{
    abi::Descriptor descriptor{};
    Specific storage{};
    Target target{};
    abi::Rule rule{};
};

bool selected(Family family, const Callbacks &callbacks)
{
    switch (family)
    {
    case Family::ps:
        return !!callbacks.ps;
    case Family::registry:
        return !!callbacks.registry;
    case Family::object:
        return !!callbacks.object;
    case Family::io:
        return !!callbacks.io;
    }
    return false;
}

// The caller thread is the only IOCP consumer. One outstanding receive makes
// ownership explicit and prevents handlers from racing queue shutdown.
class Session
{
    Api api;
    abi::Client client{};
    abi::Queue queue{};
    HANDLE port{};
    abi::Notification *slot{};
    GUID queueId{};
    bool connected{};
    bool armed{};
    std::vector<Subscription> rules;

    void stage(Event event, Target target)
    {
        auto &item = rules.emplace_back();
        item.target = target;
        auto &d = item.descriptor;
        check(CoCreateGuid(&d.id), "CoCreateGuid(rule)");
        d.order = rules.size();
        d.lifetime = abi::ruleSession;
        d.event = event;
        d.action = abi::notify;
        d.queue = queue;
        configure(d, item.storage, target);
        const auto description =
            std::format("EspCreateRule {} target={}", label(event), static_cast<UINT32>(target));
        check(api.createRule(&d, &item.rule), description);
        std::clog << description << " staged\n";
    }

    void subscribe(const Callbacks &callbacks, bool requireAllEvents)
    {
        // Descriptors point into their own Subscription. No reallocation is allowed.
        rules.reserve(maxRules);
        for (const auto &spec : catalog)
        {
            if (!selected(spec.family, callbacks) ||
                (!callbacks.only.empty() && !callbacks.only.contains(spec.event)))
                continue;
            UINT32 mask{};
            const auto hr = api.capabilities(client, spec.event, &mask);
            check(hr, std::format("EspGetEventCapabilities {}", spec.name));
            std::clog << std::format("{} capabilities=0x{:08X}\n", spec.name, mask);
            if (!(mask & abi::monitor))
            {
                if (requireAllEvents)
                    throw std::runtime_error(std::format("{} lacks monitor capability", spec.name));
                std::clog << "  skipped (monitor unavailable)\n";
                continue;
            }
            if (spec.family == Family::object)
            {
                for (const auto target : targets)
                    stage(spec.event, target);
            }
            else
                stage(spec.event, Target::none);
        }

        if (rules.empty())
            throw std::runtime_error("no selected event has monitor capability");
        std::array<abi::Update, maxRules> updates{};
        for (size_t i = 0; i < rules.size(); ++i)
        {
            updates[i].type = abi::add;
            updates[i].rule = rules[i].rule;
        }
        // No replacement flags, no changes to other clients or persisted rules.
        check(api.update(client, 0, static_cast<UINT32>(rules.size()), updates.data()), "EspUpdateRules");
        std::clog << "active session rules=" << rules.size() << '\n';
    }

    void deliver(const Callbacks &handlers)
    {
        if (slot->version != abi::version1 || slot->queue != queueId || !slot->data)
            throw std::runtime_error("unexpected queue, notification version or data");
        const auto &data = *static_cast<const abi::Data *>(slot->data);
        const auto match = std::find_if(rules.begin(), rules.end(), [&](const Subscription &s) {
            return s.descriptor.id == data.rule && s.descriptor.event == data.event;
        });
        if (match == rules.end())
            throw std::runtime_error("unrecognized rule/event pair");
        dispatch(data, match->target, handlers);
    }

    static void report(HRESULT result, const char *name, HRESULT &first) noexcept
    {
        if (FAILED(result))
        {
            if (SUCCEEDED(first))
                first = result;
            std::fprintf(stderr, "%s failed (HRESULT 0x%08lX)\n", name, static_cast<unsigned long>(result));
        }
    }

    HRESULT shutdown() noexcept
    {
        HRESULT first = S_OK;
        if (connected)
        {
            const HRESULT hr = api.disconnectQueue(queue);
            report(hr, "EspDisconnectEventQueue", first);
            if (SUCCEEDED(hr))
                connected = false;
        }
        // One delivery can race the final timeout. After disconnect, inspect
        // already posted packets without blocking or invoking another handler.
        if (port && armed && !connected)
        {
            for (int i = 0; i < 2; ++i)
            {
                DWORD bytes{};
                ULONG_PTR key{};
                OVERLAPPED *packet{};
                if (!GetQueuedCompletionStatus(port, &bytes, &key, &packet, 0))
                {
                    const DWORD error = GetLastError();
                    if (error != WAIT_TIMEOUT)
                        report(HRESULT_FROM_WIN32(error), "drain", first);
                    break;
                }
                if (key == abi::packetEvent && reinterpret_cast<void *>(packet) == slot)
                {
                    report(api.complete(slot), "complete late packet", first);
                    break;
                }
            }
        }
        for (auto &item : rules)
            if (item.rule)
                report(api.closeRule(item.rule), "EspCloseRule", first);
        rules.clear();
        if (queue)
        {
            const auto hr = api.closeQueue(queue);
            report(hr, "EspCloseEventQueue", first);
            if (SUCCEEDED(hr))
                connected = false;
            queue = nullptr;
        }
        if (port && !CloseHandle(port))
            report(HRESULT_FROM_WIN32(GetLastError()), "CloseHandle", first);
        port = nullptr;
        // Never free a buffer if both disconnect and close failed.
        if (slot && (!connected || !armed))
            api.freeNote(slot);
        slot = nullptr;
        if (client)
            report(api.disconnect(client), "EspDisconnectClient", first);
        client = nullptr;
        connected = false;
        return first;
    }

  public:
    ~Session()
    {
        shutdown();
    }

    void run(const GUID &id, const Callbacks &callbacks, Limits limits)
    {
        check(api.connect(&id, &client), "EspConnectClient");
        std::clog << "connected to registered client\n";
        check(CoCreateGuid(&queueId), "CoCreateGuid(queue)");
        const abi::QueueDescriptor desc{queueId, abi::asyncQueue, abi::queueSession, 1024 * 1024,
                                        abi::version1};
        check(api.createQueue(client, &desc, &queue), "EspCreateEventQueue");
        check(api.connectQueue(queue, 1, &port), "EspConnectEventQueueWithIocp");
        connected = true;
        slot = api.allocate();
        if (!slot)
            throw std::bad_alloc{};
        subscribe(callbacks, limits.requireAllEvents);

        const auto end = steady_clock::now() + limits.duration;
        UINT32 received = 0;
        while (received < limits.notifications)
        {
            const auto remaining = ceil<milliseconds>(end - steady_clock::now());
            if (remaining.count() <= 0)
                break;
            check(api.arm(queue, slot), "EspArmEventNotification");
            armed = true;
            DWORD bytes{};
            ULONG_PTR key{};
            OVERLAPPED *packet{};
            if (!GetQueuedCompletionStatus(port, &bytes, &key, &packet,
                                           static_cast<DWORD>(remaining.count())))
            {
                const DWORD error = GetLastError();
                if (error == WAIT_TIMEOUT && !packet)
                    break;
                throw std::system_error(static_cast<int>(error), std::system_category(),
                                        "GetQueuedCompletionStatus");
            }
            if (key == abi::packetTeardown)
                throw std::runtime_error("queue disconnected unexpectedly");
            if (key != abi::packetEvent || reinterpret_cast<void *>(packet) != slot)
                throw std::runtime_error("unknown IOCP completion");
            armed = false;
            try
            {
                deliver(callbacks);
            }
            catch (...)
            {
                HRESULT ignored = S_OK;
                report(api.complete(slot), "EspCompleteEventNotification after exception", ignored);
                throw;
            }
            check(api.complete(slot), "EspCompleteEventNotification");
            ++received;
        }
        check(shutdown(), "session cleanup");
        std::clog << "disconnected, notifications dispatched=" << received << '\n';
    }
};
} // namespace

void observe(const GUID &client, const Callbacks &handlers, Limits limits)
{
    if (client == GUID_NULL || limits.duration.count() < 1 || limits.duration.count() > 300 ||
        !limits.notifications || limits.notifications > 100000 ||
        !(handlers.ps || handlers.io || handlers.object || handlers.registry))
        throw std::invalid_argument("invalid client, capture bounds or empty callback set");
    Session{}.run(client, handlers, limits);
}

void registerClient(const GUID &client, const std::wstring &name, const std::wstring &altitude)
{
    if (client == GUID_NULL || name.empty() || name.size() > 255 || name.find(L'\0') != std::wstring::npos ||
        altitude.empty() || altitude.size() > 255 ||
        altitude.find_first_not_of(L"0123456789.") != std::wstring::npos || altitude.front() == L'.' ||
        altitude.back() == L'.' || std::count(altitude.begin(), altitude.end(), L'.') > 1)
        throw std::invalid_argument("invalid client ID, name or decimal altitude");
    const abi::ClientDescriptor descriptor{client, name.c_str(), altitude.c_str()};
    const Module dll;
    check(dll.resolve<Register>("EspRegisterClient")(&descriptor), "EspRegisterClient");
}
} // namespace wesp
