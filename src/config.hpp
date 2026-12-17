#pragma once

#include "abi.hpp"

namespace wesp::abi
{
// These property IDs belong to distinct namespaces. Each query requests one value.
inline constexpr UINT32 pid = 6, tid = 1, normalizedNtPath = 1, keyNtPath = 1;

// Common layouts of ESP_*_CONFIG members. Keep nested structs intact so their
// tail padding and alignment follow MSVC's default x64 packing.
struct List
{
    UINT32 count;
    const void *items;
};
struct ObjectConfig
{
    void *filter;
    List context;
    BOOL include;
    UINT32 bindingCount;
    const void *bindings;
};
struct BaseConfig
{
    UINT32 flags;
    ObjectConfig object;
    UINT32 count;
    const UINT32 *properties;
};
struct VolumeConfig
{
    BaseConfig volume, disk;
};
struct FileConfig
{
    BaseConfig file;
    VolumeConfig volume;
};
struct StreamConfig
{
    BaseConfig stream;
    FileConfig file;
};
struct FileObjectConfig
{
    BaseConfig file, transaction;
    UINT32 type;
    union {
        StreamConfig stream;
        VolumeConfig volume;
        BaseConfig pipe, mailslot;
    };
};
struct ProcessConfig
{
    BaseConfig process, token;
    StreamConfig image;
    const ProcessConfig *parent;
};
struct ThreadConfig
{
    BaseConfig thread, token;
    ProcessConfig owner;
};
struct KeyObjectConfig
{
    BaseConfig object, key, transaction;
};
struct Scalar
{
    void *filter;
    UINT64 binding;
};
struct Capture
{
    void *filter;
    UINT64 binding;
    BOOL include;
};
struct PathConfig
{
    void *filter;
    UINT64 binding;
    BOOL include;
    UINT32 format;
};
struct RangeConfig
{
    void *filter;
    UINT64 offset, length;
};
struct RegData
{
    void *filter;
    UINT64 binding;
    UINT32 type;
    BOOL include;
};
struct ValueConfig
{
    Scalar type, size;
    RegData data;
    BOOL include;
};

struct ThreadCreateConfig
{
    ThreadConfig subject;
    Scalar flags;
};
struct ProcessCreateConfig
{
    ProcessConfig subject;
    FileObjectConfig file;
    Capture command;
    ThreadConfig creator;
};
struct ImageConfig
{
    ProcessConfig subject;
    FileObjectConfig file;
    Scalar base;
    Capture basic;
    PathConfig mapped;
    Scalar size, properties;
};
struct KeyCreateConfig
{
    BaseConfig key;
    Scalar options;
    Capture keyClass, security;
    Scalar access, granted, wow64, attributes;
    KeyObjectConfig result;
};
struct KeyOpenConfig
{
    BaseConfig key;
    Scalar options, access, granted, wow64, attributes;
    KeyObjectConfig result;
};
struct KeyNameConfig
{
    KeyObjectConfig object;
    Capture name;
};
struct ValueSetConfig
{
    KeyNameConfig key;
    ValueConfig oldData, newData;
};
struct ValueDeleteConfig
{
    KeyNameConfig key;
    ValueConfig data;
};

struct TargetConfig
{
    Target type;
    union {
        ThreadConfig thread;
        ProcessConfig process;
        BaseConfig desktop;
    };
};
struct HandleCreateConfig
{
    TargetConfig target;
    Scalar kernel, desired, original;
};
struct HandleDuplicateConfig
{
    TargetConfig target;
    ProcessConfig source, destination;
    Scalar kernel, desired, original;
};

struct OperationConfig
{
    Scalar flags;
    ThreadConfig thread;
    ProcessConfig process;
    FileObjectConfig file;
    Scalar irpFlags, operationFlags, kernel, priority;
};
struct RemoteConfig
{
    Scalar present;
    Capture share, sid;
    void *addressFilter;
    void *portFilter;
    BOOL include;
};
struct AccessConfig
{
    Scalar flags, remaining, previous, original;
    Capture security;
    BaseConfig token;
};
struct EcpConfig
{
    void *filter;
    List descriptors;
};
struct FileCreateConfig
{
    OperationConfig operation;
    Scalar access, options, disposition, attributes, share, allocation;
    EcpConfig ecp;
    RemoteConfig remote;
    AccessConfig state;
    Scalar outcome;
};
struct FileOpenConfig
{
    OperationConfig operation;
    Scalar access, options, disposition, attributes, share;
    EcpConfig ecp;
    RemoteConfig remote;
    AccessConfig state;
};
struct FileReadConfig
{
    OperationConfig operation;
    RangeConfig range;
};
struct FileWriteConfig
{
    OperationConfig operation;
    RangeConfig range;
    Scalar size;
    Capture contents;
};

struct CommonConfig
{
    void *filter;
    List context, properties, bindings;
};
struct EventConfig
{
    CommonConfig common;
    const void *specific;
};
struct RuleConfig
{
    EventConfig event;
    CommonConfig client;
    ThreadConfig thread;
    ProcessConfig process;
    List extensions;
};
struct Modify
{
    UINT32 type, size;
    const void *data;
};
struct Descriptor
{
    GUID id;
    UINT64 order;
    UINT32 lifetime, flags;
    Event event;
    RuleConfig config;
    Modify modify;
    UINT32 action;
    union {
        Queue queue;
        struct
        {
            UINT32 count;
            Rule *items;
        } subrules;
    };
};
static_assert(sizeof(BaseConfig) == 64 && sizeof(ProcessConfig) == 392 && sizeof(ThreadConfig) == 520);
static_assert(sizeof(RuleConfig) == 1048 && offsetof(Descriptor, action) == 1104 &&
              sizeof(Descriptor) == 1128);
} // namespace wesp::abi
