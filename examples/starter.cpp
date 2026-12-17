// Alternative entry point for an enrolled application. Supply its registered GUID.
// This example is separate from the console target and performs no registration.
#include "watch.hpp"
#include <iostream>

void watchSecurityEvents(const GUID &client)
{
    wesp::Watch watch;
    watch.onProcessCreate([](const wesp::Execution &process) {
        if (process.subjectPid.value)
            std::wcout << L"New process " << *process.subjectPid.value << L'\n';
    });
    watch.onImageLoad([](const wesp::Execution &image) {
        if (image.imageSize)
            std::wcout << L"Image load, bytes " << *image.imageSize << L'\n';
    });
    watch.onRegistryValueSet([](const wesp::Context &context, const wesp::Registry &change) {
        std::wcout << L"Registry event " << context.sequence << L", key name available "
                   << change.key.value.has_value() << L'\n';
    });
    watch.onHandleDuplicate([](const wesp::Handle &handle) {
        if (handle.sourcePid.value && handle.destinationPid.value)
            std::wcout << L"Handle duplicate from " << *handle.sourcePid.value << L" to "
                       << *handle.destinationPid.value << L'\n';
    });
    watch.onFileWrite([](const wesp::File &file) {
        if (file.length)
            std::wcout << L"Requested write, bytes " << *file.length << L'\n';
    });
    watch.run(client);
}
