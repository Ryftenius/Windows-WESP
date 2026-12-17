#pragma once

#include "observer.hpp"
#include <concepts>
#include <map>
#include <stdexcept>
#include <utility>

namespace wesp
{
// Named subscriptions for the common case. No ESP handles or rule descriptors
// escape into user code. Registering the same event again replaces its handler.
class Watch
{
    template <class T> using Table = std::map<Event, Handler<T>>;
    Table<Execution> execution;
    Table<Registry> registry;
    Table<Handle> handles;
    Table<File> files;

    template <class T, class Fn> Watch &bind(Table<T> &table, Event event, Fn fn)
    {
        if constexpr (std::invocable<Fn &, const Context &, const T &>)
        {
            table.insert_or_assign(event, Handler<T>{std::move(fn)});
        }
        else
        {
            static_assert(std::invocable<Fn &, const T &>,
                          "Use (const Record&) or (const Context&, const Record&)");
            std::function<void(const T &)> simple = std::move(fn);
            if (!simple)
                throw std::invalid_argument("empty event handler");
            table.insert_or_assign(
                event, [simple = std::move(simple)](const Context &, const T &record) { simple(record); });
        }
        return *this;
    }

    template <class T> static void select(const Table<T> &table, Handler<T> &family, std::set<Event> &only)
    {
        if (table.empty())
            return;
        for (const auto &[event, fn] : table)
        {
            if (!fn)
                throw std::invalid_argument("empty event handler");
            only.insert(event);
        }
        // Snapshot handlers once, so changes to a Watch apply to its next run.
        family = [table](const Context &context, const T &record) {
            table.at(context.event)(context, record);
        };
    }

  public:
    // Execution records
    Watch &onProcessCreate(auto fn)
    {
        return bind(execution, Event::processCreate, std::move(fn));
    }
    Watch &onProcessExit(auto fn)
    {
        return bind(execution, Event::processExit, std::move(fn));
    }
    Watch &onImageLoad(auto fn)
    {
        return bind(execution, Event::imageLoad, std::move(fn));
    }
    Watch &onThreadCreate(auto fn)
    {
        return bind(execution, Event::threadCreate, std::move(fn));
    }
    Watch &onThreadStart(auto fn)
    {
        return bind(execution, Event::threadStart, std::move(fn));
    }
    Watch &onThreadExit(auto fn)
    {
        return bind(execution, Event::threadExit, std::move(fn));
    }

    // Registry records
    Watch &onRegistryKeyCreate(auto fn)
    {
        return bind(registry, Event::keyCreate, std::move(fn));
    }
    Watch &onRegistryKeyOpen(auto fn)
    {
        return bind(registry, Event::keyOpen, std::move(fn));
    }
    Watch &onRegistryKeyDelete(auto fn)
    {
        return bind(registry, Event::keyDelete, std::move(fn));
    }
    Watch &onRegistryKeyRename(auto fn)
    {
        return bind(registry, Event::keyRename, std::move(fn));
    }
    Watch &onRegistryValueSet(auto fn)
    {
        return bind(registry, Event::valueSet, std::move(fn));
    }
    Watch &onRegistryValueDelete(auto fn)
    {
        return bind(registry, Event::valueDelete, std::move(fn));
    }

    // Handle records
    Watch &onHandleCreate(auto fn)
    {
        return bind(handles, Event::handleCreate, std::move(fn));
    }
    Watch &onHandleDuplicate(auto fn)
    {
        return bind(handles, Event::handleDuplicate, std::move(fn));
    }

    // File records
    Watch &onFileCreate(auto fn)
    {
        return bind(files, Event::fileCreate, std::move(fn));
    }
    Watch &onFileOpen(auto fn)
    {
        return bind(files, Event::fileOpen, std::move(fn));
    }
    Watch &onFileRead(auto fn)
    {
        return bind(files, Event::fileRead, std::move(fn));
    }
    Watch &onFileWrite(auto fn)
    {
        return bind(files, Event::fileWrite, std::move(fn));
    }
    Watch &onFileCleanup(auto fn)
    {
        return bind(files, Event::fileCleanup, std::move(fn));
    }

    void run(const GUID &client, Limits limits = {}) const
    {
        Callbacks callbacks;
        select(execution, callbacks.ps, callbacks.only);
        select(registry, callbacks.registry, callbacks.only);
        select(handles, callbacks.object, callbacks.only);
        select(files, callbacks.io, callbacks.only);
        if (callbacks.only.empty())
            throw std::invalid_argument("select at least one event");
        observe(client, callbacks, limits);
    }
};
} // namespace wesp
