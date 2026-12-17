#pragma once

#include "config.hpp"
#include <bit>
#include <format>
#include <stdexcept>
#include <system_error>

namespace wesp::detail
{
inline void check(HRESULT result, std::string_view operation)
{
    if (FAILED(result))
        throw std::runtime_error(
            std::format("{} failed (HRESULT 0x{:08X})", operation, static_cast<UINT32>(result)));
}

class Module
{
    HMODULE module = LoadLibraryExW(L"espclient.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);

  public:
    Module()
    {
        if (!module)
            throw std::system_error(static_cast<int>(GetLastError()), std::system_category(),
                                    "System32/espclient.dll");
    }
    Module(const Module &) = delete;
    Module &operator=(const Module &) = delete;
    ~Module()
    {
        FreeLibrary(module);
    }

    template <class Function> Function resolve(const char *name) const
    {
        auto address = GetProcAddress(module, name);
        if (!address)
            throw std::runtime_error(std::format("espclient.dll missing export {}", name));
        return std::bit_cast<Function>(address);
    }
};

using Register = HRESULT(WINAPI *)(const abi::ClientDescriptor *);

struct Api
{
    Module dll;
    using ConnectClient = HRESULT(WINAPI *)(const GUID *, abi::Client *);
    ConnectClient connect = dll.resolve<ConnectClient>("EspConnectClient");
    using DisconnectClient = HRESULT(WINAPI *)(abi::Client);
    DisconnectClient disconnect = dll.resolve<DisconnectClient>("EspDisconnectClient");
    using GetEventCapabilities = HRESULT(WINAPI *)(abi::Client, Event, UINT32 *);
    GetEventCapabilities capabilities = dll.resolve<GetEventCapabilities>("EspGetEventCapabilities");
    using CreateEventQueue = HRESULT(WINAPI *)(abi::Client, const abi::QueueDescriptor *, abi::Queue *);
    CreateEventQueue createQueue = dll.resolve<CreateEventQueue>("EspCreateEventQueue");
    using CloseEventQueue = HRESULT(WINAPI *)(abi::Queue);
    CloseEventQueue closeQueue = dll.resolve<CloseEventQueue>("EspCloseEventQueue");
    using ConnectEventQueueWithIocp = HRESULT(WINAPI *)(abi::Queue, UINT32, HANDLE *);
    ConnectEventQueueWithIocp connectQueue =
        dll.resolve<ConnectEventQueueWithIocp>("EspConnectEventQueueWithIocp");
    using DisconnectEventQueue = HRESULT(WINAPI *)(abi::Queue);
    DisconnectEventQueue disconnectQueue = dll.resolve<DisconnectEventQueue>("EspDisconnectEventQueue");
    using AllocateEventNotification = abi::Notification *(WINAPI *)();
    AllocateEventNotification allocate =
        dll.resolve<AllocateEventNotification>("EspAllocateEventNotification");
    using ArmEventNotification = HRESULT(WINAPI *)(abi::Queue, abi::Notification *);
    ArmEventNotification arm = dll.resolve<ArmEventNotification>("EspArmEventNotification");
    using CompleteEventNotification = HRESULT(WINAPI *)(abi::Notification *);
    CompleteEventNotification complete =
        dll.resolve<CompleteEventNotification>("EspCompleteEventNotification");
    using FreeEventNotification = void(WINAPI *)(abi::Notification *);
    FreeEventNotification freeNote = dll.resolve<FreeEventNotification>("EspFreeEventNotification");
    using CreateRule = HRESULT(WINAPI *)(const abi::Descriptor *, abi::Rule *);
    CreateRule createRule = dll.resolve<CreateRule>("EspCreateRule");
    using CloseRule = HRESULT(WINAPI *)(abi::Rule);
    CloseRule closeRule = dll.resolve<CloseRule>("EspCloseRule");
    using UpdateRules = HRESULT(WINAPI *)(abi::Client, UINT32, UINT32, const abi::Update *);
    UpdateRules update = dll.resolve<UpdateRules>("EspUpdateRules");
};
} // namespace wesp::detail
