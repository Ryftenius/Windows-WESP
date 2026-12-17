#include "events.hpp"
#include <stdexcept>

namespace wesp
{
std::string_view label(Event event) noexcept
{
    for (const auto &entry : detail::catalog)
        if (entry.event == event)
            return entry.name;
    return "unknown";
}

namespace detail
{
using namespace abi;

namespace
{
void request(BaseConfig &object, const UINT32 &property)
{
    object.count = 1;
    object.properties = &property;
}
void execution(ThreadConfig &thread)
{
    request(thread.thread, tid);
    request(thread.owner.process, pid);
}
void handleTarget(TargetConfig &config, Target type)
{
    config.type = type;
    switch (type)
    {
    case Target::thread:
        execution(config.thread);
        break;
    case Target::process:
        config.process = {};
        request(config.process.process, pid);
        break;
    case Target::desktop:
        config.desktop = {};
        break;
    default:
        throw std::invalid_argument("invalid object target");
    }
}
void fileOperation(OperationConfig &operation)
{
    request(operation.file.file, normalizedNtPath);
    request(operation.process.process, pid);
}

template <class T> Field<T> unavailable(HRESULT hr = E_INVALIDARG)
{
    return {std::nullopt, hr};
}

// The session requests exactly one property per object. Never iterate an untrusted count.
template <class T, class Decode> Field<T> read(const Object &object, UINT32 id, Kind kind, Decode decode)
{
    const auto &query = object.query;
    if (!query.count)
        return {};
    if (query.count != 1 || !query.properties)
        return unavailable<T>();
    const Property &property = *query.properties;
    if (property.id != id)
        return unavailable<T>();
    if (property.kind == Kind::error)
        return unavailable<T>(FAILED(property.error) ? property.error : E_FAIL);
    if (property.kind != kind)
        return unavailable<T>();
    return decode(property);
}

Id number(const Object &object, UINT32 id)
{
    return read<UINT32>(object, id, Kind::uint32, [](const Property &p) { return Id{p.integer, S_OK}; });
}

Name copyString(const String &text)
{
    if (text.bytes % sizeof(wchar_t) || (text.bytes && !text.data))
        return unavailable<std::wstring>();
    if (!text.bytes)
        return {std::wstring{}, S_OK};
    if (text.bytes / sizeof(wchar_t) > 4096)
        return unavailable<std::wstring>(HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW));
    return {std::wstring(text.data, text.bytes / sizeof(wchar_t)), S_OK};
}

Name path(const Object &object, UINT32 id)
{
    return read<std::wstring>(object, id, Kind::string, [](const Property &p) {
        return p.string ? copyString(*p.string) : unavailable<std::wstring>(E_POINTER);
    });
}
Id processId(const Process *subject)
{
    return subject ? number(subject->object, pid) : Id{};
}

template <class T> const T &parameters(const Data &data)
{
    return *static_cast<const T *>(data.parameters);
}

Execution decodeExecution(const Data &data)
{
    Execution out{};
    if (data.event <= Event::threadExit)
    {
        const auto &thread = parameters<Thread>(data);
        out.subjectTid = number(thread.object, tid);
        out.subjectPid = processId(thread.owner);
    }
    else
    {
        out.subjectPid = processId(&parameters<Process>(data));
        if (data.event == Event::imageLoad)
        {
            const auto &image = parameters<ImagePrefix>(data);
            out.image = path(image.file.object, normalizedNtPath);
            out.imageSize = image.size;
        }
        else if (data.event == Event::processCreate)
        {
            struct CreatePrefix
            {
                Process subject;
                FileObject file;
            };
            out.image = path(parameters<CreatePrefix>(data).file.object, normalizedNtPath);
        }
    }
    return out;
}

Registry decodeRegistry(const Data &data)
{
    Registry out{};
    if (data.event == Event::keyCreate || data.event == Event::keyOpen)
    {
        out.key = path(parameters<Object>(data), keyNtPath);
        out.desiredAccess = data.event == Event::keyCreate ? parameters<KeyCreatePrefix>(data).access
                                                           : parameters<KeyOpenPrefix>(data).access;
    }
    else
    {
        const auto &key = parameters<KeyObject>(data);
        if (key.key)
            out.key = path(*key.key, keyNtPath);
        if (data.event != Event::keyDelete)
            out.valueOrNewName = copyString(parameters<KeyNamePrefix>(data).name);
    }
    return out;
}

Handle decodeHandle(const Data &data, Target expected)
{
    const auto &target = parameters<HandleTarget>(data);
    if (target.type != expected)
        throw std::runtime_error("unexpected handle target");
    Handle out{};
    out.type = target.type;
    if (target.type == Target::process)
        out.subjectId = processId(&target.process);
    if (target.type == Target::thread)
        out.subjectId = number(target.thread.object, tid);
    Access access{};
    if (data.event == Event::handleDuplicate)
    {
        const auto &dup = parameters<HandleDuplicate>(data);
        out.sourcePid = processId(&dup.source);
        out.destinationPid = processId(&dup.destination);
        access = dup.access;
    }
    else
        access = parameters<HandleCreate>(data).access;
    out.kernel = access.kernel != FALSE;
    out.desiredAccess = access.desired;
    out.originalAccess = access.original;
    return out;
}

File decodeFile(const Data &data)
{
    const auto &op = parameters<Operation>(data);
    File out{};
    out.ioFlags = op.flags;
    out.irpFlags = op.irpFlags;
    out.kernelRequest = op.kernel != FALSE;
    if (op.file)
        out.path = path(op.file->object, normalizedNtPath);
    out.requestorPid = processId(op.process);
    if (data.event == Event::fileCreate || data.event == Event::fileOpen)
        out.desiredAccess = parameters<FileOpenPrefix>(data).access;
    if (data.event == Event::fileRead || data.event == Event::fileWrite)
    {
        const auto &range = parameters<FileRangePrefix>(data);
        out.offset = range.offset;
        out.length = range.length;
    }
    return out;
}
} // namespace

void configure(Descriptor &d, Specific &storage, Target target)
{
    request(d.config.process.process, pid);
    request(d.config.thread.thread, tid);
    // Keep the active configuration alive through rule application.
    switch (d.event)
    {
    case Event::threadCreate:
        execution(storage.emplace<ThreadCreateConfig>().subject);
        break;
    case Event::threadStart:
    case Event::threadExit:
        execution(storage.emplace<ThreadConfig>());
        break;
    case Event::processCreate: {
        auto &c = storage.emplace<ProcessCreateConfig>();
        request(c.subject.process, pid);
        request(c.file.file, normalizedNtPath);
        break;
    }
    case Event::processExit:
        request(storage.emplace<ProcessConfig>().process, pid);
        break;
    case Event::imageLoad: {
        auto &c = storage.emplace<ImageConfig>();
        request(c.subject.process, pid);
        request(c.file.file, normalizedNtPath);
        break;
    }
    case Event::keyCreate:
        request(storage.emplace<KeyCreateConfig>().key, keyNtPath);
        break;
    case Event::keyOpen:
        request(storage.emplace<KeyOpenConfig>().key, keyNtPath);
        break;
    case Event::keyDelete:
        request(storage.emplace<KeyObjectConfig>().key, keyNtPath);
        break;
    case Event::valueSet:
    case Event::valueDelete:
    case Event::keyRename: {
        auto &c = d.event == Event::valueSet      ? storage.emplace<ValueSetConfig>().key
                  : d.event == Event::valueDelete ? storage.emplace<ValueDeleteConfig>().key
                                                  : storage.emplace<KeyNameConfig>();
        request(c.object.key, keyNtPath);
        c.name.include = TRUE;
        break;
    }
    case Event::handleCreate:
        handleTarget(storage.emplace<HandleCreateConfig>().target, target);
        break;
    case Event::handleDuplicate: {
        auto &c = storage.emplace<HandleDuplicateConfig>();
        handleTarget(c.target, target);
        request(c.source.process, pid);
        request(c.destination.process, pid);
        break;
    }
    case Event::fileCreate:
        fileOperation(storage.emplace<FileCreateConfig>().operation);
        break;
    case Event::fileOpen:
        fileOperation(storage.emplace<FileOpenConfig>().operation);
        break;
    case Event::fileRead:
        fileOperation(storage.emplace<FileReadConfig>().operation);
        break;
    case Event::fileWrite:
        fileOperation(storage.emplace<FileWriteConfig>().operation);
        break;
    case Event::fileCleanup:
        fileOperation(storage.emplace<OperationConfig>());
        break;
    default:
        throw std::invalid_argument("unknown event");
    }
    d.config.event.specific = std::visit([](auto &c) -> const void * { return &c; }, storage);
}

void dispatch(const Data &data, Target target, const Callbacks &handlers)
{
    if (!data.parameters || data.action != notify)
        throw std::runtime_error("invalid notification");
    const Context context{data.sequence,
                          data.rule,
                          data.flags,
                          data.event,
                          processId(&data.process),
                          number(data.thread.object, tid)};
    for (auto &spec : catalog)
    {
        if (spec.event != data.event)
            continue;
        switch (spec.family)
        {
        case Family::ps:
            return handlers.ps(context, decodeExecution(data));
        case Family::registry:
            return handlers.registry(context, decodeRegistry(data));
        case Family::object:
            return handlers.object(context, decodeHandle(data, target));
        case Family::io:
            return handlers.io(context, decodeFile(data));
        }
    }
    throw std::runtime_error("unknown event type");
}
} // namespace detail
} // namespace wesp
