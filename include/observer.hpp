#pragma once

#include <Windows.h>
#include <chrono>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <string_view>

namespace wesp
{
// These values correspond to the selected ESP_EVENT_TYPE entries.
enum class Event : UINT32
{
    threadCreate = 1,
    threadStart,
    threadExit,
    processCreate = 1000,
    processExit,
    imageLoad,
    fileCreate = 2000,
    fileOpen,
    fileRead,
    fileWrite,
    fileCleanup,
    keyCreate = 7000,
    keyOpen,
    keyDelete,
    valueSet,
    valueDelete,
    keyRename,
    handleCreate = 8000,
    handleDuplicate
};

enum class Target : UINT32
{
    none = 0,
    thread = 1,
    process = 2,
    desktop = 10
};

template <class T> struct Field
{
    std::optional<T> value;
    HRESULT status = HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
};

using Id = Field<UINT32>;
using Name = Field<std::wstring>;

struct Context
{
    UINT64 sequence;
    GUID rule;
    UINT32 flags;
    Event event;
    Id currentPid, currentTid;
};

struct Execution
{
    Id subjectPid, subjectTid;
    Name image;
    std::optional<UINT64> imageSize;
};

struct Registry
{
    Name key, valueOrNewName;
    std::optional<UINT32> desiredAccess;
};

struct Handle
{
    Target type;
    Id subjectId, sourcePid, destinationPid;
    UINT32 desiredAccess, originalAccess;
    bool kernel;
};

struct File
{
    Name path;
    Id requestorPid;
    UINT32 ioFlags, irpFlags;
    bool kernelRequest;
    std::optional<UINT32> desiredAccess;
    std::optional<UINT64> offset, length;
};

// Each nonempty handler selects its family. Copy a record to retain it after return.
template <class T> using Handler = std::function<void(const Context &, const T &)>;
struct Callbacks
{
    Handler<Execution> ps;
    Handler<Registry> registry;
    Handler<Handle> object;
    Handler<File> io;
    // Empty selects every event in each enabled family. Watch sets an exact subset.
    std::set<Event> only{};
};

struct Limits
{
    std::chrono::seconds duration{10};
    UINT32 notifications = 100;
    // Fail before EspUpdateRules if any selected type lacks monitor capability.
    bool requireAllEvents = false;
};

std::string_view label(Event event) noexcept;
// A dedicated, already registered client ID is required. Throws on setup or delivery failure.
void observe(const GUID &client, const Callbacks &handlers, Limits limits = {});
// Persistent installer operation. Never called implicitly by observe().
void registerClient(const GUID &client, const std::wstring &name, const std::wstring &altitude);
} // namespace wesp
