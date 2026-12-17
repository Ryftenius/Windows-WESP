#pragma once

#include "observer.hpp"
#include <cstddef>

// Narrow x64 projection of the published Win32 WESP types. Unused pointer targets
// are opaque. Parameter prefixes are read only after checking the event discriminator.
// See layout.cpp for comparisons against esptypes.h when supplied by an SDK.
namespace wesp::abi
{
using Client = struct ClientTag *;
using Queue = struct QueueTag *;
using Rule = struct RuleTag *;

struct ClientDescriptor
{
    GUID id;
    PCWSTR name, altitude;
};
constexpr UINT32 asyncQueue = 1, queueSession = 1, version1 = 1;
constexpr UINT32 monitor = 1, notify = 1, ruleSession = 1, add = 1;
constexpr ULONG_PTR packetEvent = 0, packetTeardown = 1;

struct QueueDescriptor
{
    GUID id;
    UINT32 type, lifetime, capacity, version;
};

struct Update
{
    UINT32 type;
    union {
        GUID id;
        Rule rule;
    };
};

struct String
{
    UINT16 bytes;
    PCWCH data;
};
enum class Kind : UINT32
{
    error = 0,
    uint32 = 5,
    string = 8
};
struct Property
{
    UINT32 id;
    Kind kind;
    union {
        HRESULT error;
        UINT32 integer;
        const String *string;
    };
};
struct Query
{
    UINT32 count;
    const Property *properties;
};
struct Object
{
    void *handle;
    Query query;
};
struct Process
{
    Object object;
    const void *token;
    const void *image;
    const Process *parent;
};
struct Thread
{
    Object object;
    const void *token;
    const Process *owner;
};
struct FileObject
{
    Object object;
    const void *transaction;
    UINT32 type;
    const void *target;
};
struct KeyObject
{
    Object object;
    const Object *key;
    const void *transaction;
};

struct Data
{
    UINT64 sequence;
    GUID rule;
    UINT32 action, flags;
    Thread thread;
    Process process;
    Event event;
    Query clientQuery, eventQuery;
    const void *parameters;
};
struct Notification
{
    GUID queue;
    UINT32 version;
    const void *data;
};

struct ImagePrefix
{
    Process process;
    FileObject file;
    UINT64 base;
    const void *basic;
    UINT32 format;
    String path;
    UINT64 size;
};
struct KeyCreatePrefix
{
    Object key;
    UINT32 options;
    String keyClass;
    const void *security;
    UINT32 access;
};
struct KeyOpenPrefix
{
    Object key;
    UINT32 options, access;
};
struct KeyNamePrefix
{
    KeyObject object;
    String name;
};
struct HandleTarget
{
    Target type;
    union {
        Thread thread;
        Process process;
        Object desktop;
    };
};
struct Access
{
    BOOL kernel;
    UINT32 desired, original;
};
struct HandleCreate
{
    HandleTarget target;
    Access access;
};
struct HandleDuplicate
{
    HandleTarget target;
    Process source, destination;
    Access access;
};
struct Operation
{
    UINT32 flags;
    const Thread *thread;
    const Process *process;
    const FileObject *file;
    UINT32 irpFlags;
    UINT8 operationFlags;
    BOOL kernel;
    UINT32 priority;
};
struct FileOpenPrefix
{
    Operation operation;
    UINT32 access;
};
struct FileRangePrefix
{
    Operation operation;
    UINT64 offset, length;
};

static_assert(sizeof(void *) == 8 && sizeof(Property) == 16 && sizeof(Notification) == 32);
static_assert(sizeof(Data) == 168 && offsetof(Data, event) == 120);
static_assert(sizeof(QueueDescriptor) == 32 && sizeof(Update) == 24);
} // namespace wesp::abi
