#pragma once
#include "config.hpp"
#include <array>
#include <variant>

namespace wesp::detail
{
enum class Family
{
    ps,
    registry,
    object,
    io
};
struct Spec
{
    Event event;
    Family family;
    std::string_view name;
};

inline constexpr Spec catalog[] = {{Event::threadCreate, Family::ps, "thread.create"},
                                   {Event::threadStart, Family::ps, "thread.start"},
                                   {Event::threadExit, Family::ps, "thread.terminate"},
                                   {Event::processCreate, Family::ps, "process.create"},
                                   {Event::processExit, Family::ps, "process.terminate"},
                                   {Event::imageLoad, Family::ps, "process.load_image"},
                                   {Event::keyCreate, Family::registry, "registry.create_key"},
                                   {Event::keyOpen, Family::registry, "registry.open_key"},
                                   {Event::keyDelete, Family::registry, "registry.delete_key"},
                                   {Event::valueSet, Family::registry, "registry.set_value"},
                                   {Event::valueDelete, Family::registry, "registry.delete_value"},
                                   {Event::keyRename, Family::registry, "registry.rename_key"},
                                   {Event::handleCreate, Family::object, "object.create_handle"},
                                   {Event::handleDuplicate, Family::object, "object.duplicate_handle"},
                                   {Event::fileCreate, Family::io, "file.create"},
                                   {Event::fileOpen, Family::io, "file.open"},
                                   {Event::fileRead, Family::io, "file.read"},
                                   {Event::fileWrite, Family::io, "file.write"},
                                   {Event::fileCleanup, Family::io, "file.cleanup"}};

using Specific =
    std::variant<abi::ThreadCreateConfig, abi::ThreadConfig, abi::ProcessCreateConfig, abi::ProcessConfig,
                 abi::ImageConfig, abi::KeyCreateConfig, abi::KeyOpenConfig, abi::KeyObjectConfig,
                 abi::ValueSetConfig, abi::ValueDeleteConfig, abi::KeyNameConfig, abi::HandleCreateConfig,
                 abi::HandleDuplicateConfig, abi::FileCreateConfig, abi::FileOpenConfig, abi::FileReadConfig,
                 abi::FileWriteConfig, abi::OperationConfig>;

void configure(abi::Descriptor &descriptor, Specific &storage, Target target);
void dispatch(const abi::Data &data, Target target, const Callbacks &handlers);
} // namespace wesp::detail
