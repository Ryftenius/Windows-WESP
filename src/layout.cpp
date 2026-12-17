#include "config.hpp"

// A public SDK may omit WESP. Detect mismatches at build time wherever the
// platform definitions are available, before a session can pass any descriptors.
#if __has_include(<esptypes.h>)
#include <esptypes.h>
namespace wesp::abi
{
#define SAME_SIZE(local, sdk) static_assert(sizeof(local) == sizeof(sdk) && alignof(local) == alignof(sdk))
#define SAME_OFFSET(local, member, sdk, field) static_assert(offsetof(local, member) == offsetof(sdk, field))
SAME_SIZE(ClientDescriptor, ESP_CLIENT_DESCRIPTOR);
SAME_SIZE(QueueDescriptor, ESP_EVENT_QUEUE_DESCRIPTOR);
SAME_SIZE(Update, ESP_RULE_UPDATE_ENTRY);
SAME_SIZE(Descriptor, ESP_RULE_DESCRIPTOR);
SAME_OFFSET(Descriptor, config, ESP_RULE_DESCRIPTOR, RuleConfig);
SAME_OFFSET(Descriptor, action, ESP_RULE_DESCRIPTOR, Action);
SAME_OFFSET(Descriptor, queue, ESP_RULE_DESCRIPTOR, u);
SAME_SIZE(RuleConfig, ESP_RULE_CONFIG);
SAME_SIZE(Property, ESP_PROPERTY);
SAME_SIZE(Notification, ESP_EVENT_NOTIFICATION);
SAME_SIZE(Data, ESP_EVENT_NOTIFICATION_DATA_V1);
SAME_OFFSET(Data, event, ESP_EVENT_NOTIFICATION_DATA_V1, EventType);
SAME_OFFSET(Data, parameters, ESP_EVENT_NOTIFICATION_DATA_V1, EventParameters);
SAME_SIZE(Process, ESP_PROCESS_INFO);
SAME_SIZE(Thread, ESP_THREAD_INFO);
SAME_SIZE(FileObject, ESP_FILE_OBJECT_INFO);
SAME_SIZE(KeyObject, ESP_REGISTRY_KEY_OBJECT_INFO);
SAME_SIZE(Operation, ESP_IO_OPERATION);
SAME_SIZE(HandleCreate, ESP_OB_CREATE_HANDLE_PARAMETERS);
SAME_SIZE(HandleDuplicate, ESP_OB_DUPLICATE_HANDLE_PARAMETERS);
SAME_OFFSET(ImagePrefix, size, ESP_PROCESS_LOAD_IMAGE_PARAMETERS, ImageSize);
SAME_OFFSET(KeyOpenPrefix, access, ESP_REG_OPEN_KEY_PARAMETERS, DesiredAccess);
SAME_OFFSET(KeyCreatePrefix, access, ESP_REG_CREATE_KEY_PARAMETERS, DesiredAccess);
SAME_OFFSET(KeyNamePrefix, name, ESP_REG_SET_VALUE_KEY_PARAMETERS, ValueName);
SAME_OFFSET(FileOpenPrefix, access, ESP_FO_CREATE_PARAMETERS, DesiredAccess);
SAME_OFFSET(FileRangePrefix, offset, ESP_FO_READ_PARAMETERS, ReadRange);
SAME_OFFSET(FileRangePrefix, offset, ESP_FO_WRITE_PARAMETERS, WriteRange);
SAME_SIZE(ThreadCreateConfig, ESP_THREAD_CREATE_CONFIG);
SAME_SIZE(ThreadConfig, ESP_THREAD_START_CONFIG);
SAME_SIZE(ThreadConfig, ESP_THREAD_TERMINATE_CONFIG);
SAME_SIZE(ProcessCreateConfig, ESP_PROCESS_CREATE_CONFIG);
SAME_SIZE(ProcessConfig, ESP_PROCESS_TERMINATE_CONFIG);
SAME_SIZE(ImageConfig, ESP_PROCESS_LOAD_IMAGE_CONFIG);
SAME_SIZE(KeyCreateConfig, ESP_REG_CREATE_KEY_CONFIG);
SAME_SIZE(KeyOpenConfig, ESP_REG_OPEN_KEY_CONFIG);
SAME_SIZE(KeyObjectConfig, ESP_REG_DELETE_KEY_CONFIG);
SAME_SIZE(KeyNameConfig, ESP_REG_RENAME_KEY_CONFIG);
SAME_SIZE(ValueSetConfig, ESP_REG_SET_VALUE_KEY_CONFIG);
SAME_SIZE(ValueDeleteConfig, ESP_REG_DELETE_VALUE_KEY_CONFIG);
SAME_SIZE(HandleCreateConfig, ESP_OB_CREATE_HANDLE_CONFIG);
SAME_SIZE(HandleDuplicateConfig, ESP_OB_DUPLICATE_HANDLE_CONFIG);
SAME_SIZE(FileCreateConfig, ESP_FO_CREATE_CONFIG);
SAME_SIZE(FileOpenConfig, ESP_FO_OPEN_CONFIG);
SAME_SIZE(FileReadConfig, ESP_FO_READ_CONFIG);
SAME_SIZE(FileWriteConfig, ESP_FO_WRITE_CONFIG);
SAME_SIZE(OperationConfig, ESP_FO_CLEANUP_CONFIG);
static_assert(pid == ESP_PROCESS_PROPERTY_ID_PID && tid == ESP_THREAD_PROPERTY_ID_TID);
static_assert(normalizedNtPath == ESP_FILE_OBJECT_PROPERTY_ID_NORMALIZED_NT_PATH);
static_assert(keyNtPath == ESP_REGISTRY_KEY_PROPERTY_ID_NT_PATH);
static_assert(static_cast<UINT32>(Kind::uint32) == ESP_VARIANT_TYPE_UINT32);
static_assert(static_cast<UINT32>(Kind::string) == ESP_VARIANT_TYPE_UNICODE_STRING);
static_assert(static_cast<UINT32>(Target::desktop) == ESP_EVENT_OBJECT_TYPE_DESKTOP);
static_assert(notify == ESP_RULE_ACTION_NOTIFY && add == ESP_RULE_UPDATE_TYPE_ADD);
static_assert(packetEvent == ESP_IOCP_COMPLETION_KEY_NOTIFICATION &&
              packetTeardown == ESP_IOCP_COMPLETION_KEY_TEARDOWN);
static_assert(static_cast<UINT32>(Event::threadCreate) == ESP_EVENT_TYPE_THREAD_CREATE);
static_assert(static_cast<UINT32>(Event::threadStart) == ESP_EVENT_TYPE_THREAD_START);
static_assert(static_cast<UINT32>(Event::threadExit) == ESP_EVENT_TYPE_THREAD_TERMINATE);
static_assert(static_cast<UINT32>(Event::processCreate) == ESP_EVENT_TYPE_PROCESS_CREATE);
static_assert(static_cast<UINT32>(Event::processExit) == ESP_EVENT_TYPE_PROCESS_TERMINATE);
static_assert(static_cast<UINT32>(Event::imageLoad) == ESP_EVENT_TYPE_PROCESS_LOAD_IMAGE);
static_assert(static_cast<UINT32>(Event::fileCreate) == ESP_EVENT_TYPE_FO_CREATE);
static_assert(static_cast<UINT32>(Event::fileOpen) == ESP_EVENT_TYPE_FO_OPEN);
static_assert(static_cast<UINT32>(Event::fileRead) == ESP_EVENT_TYPE_FO_READ);
static_assert(static_cast<UINT32>(Event::fileWrite) == ESP_EVENT_TYPE_FO_WRITE);
static_assert(static_cast<UINT32>(Event::fileCleanup) == ESP_EVENT_TYPE_FO_CLEANUP);
static_assert(static_cast<UINT32>(Event::keyCreate) == ESP_EVENT_TYPE_REG_CREATE_KEY);
static_assert(static_cast<UINT32>(Event::keyOpen) == ESP_EVENT_TYPE_REG_OPEN_KEY);
static_assert(static_cast<UINT32>(Event::keyDelete) == ESP_EVENT_TYPE_REG_DELETE_KEY);
static_assert(static_cast<UINT32>(Event::valueSet) == ESP_EVENT_TYPE_REG_SET_VALUE_KEY);
static_assert(static_cast<UINT32>(Event::valueDelete) == ESP_EVENT_TYPE_REG_DELETE_VALUE_KEY);
static_assert(static_cast<UINT32>(Event::keyRename) == ESP_EVENT_TYPE_REG_RENAME_KEY);
static_assert(static_cast<UINT32>(Event::handleCreate) == ESP_EVENT_TYPE_OB_CREATE_HANDLE);
static_assert(static_cast<UINT32>(Event::handleDuplicate) == ESP_EVENT_TYPE_OB_DUPLICATE_HANDLE);
#undef SAME_OFFSET
#undef SAME_SIZE
} // namespace wesp::abi
#else
#pragma message(                                                                                             \
    "WESP: esptypes.h absent. Building documentation-based x64 declarations without SDK comparison.")
#endif
