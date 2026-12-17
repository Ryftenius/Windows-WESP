#include "edr.hpp"
#include <combaseapi.h>
#include <iostream>

int wmain(int argc, wchar_t **argv)
try
{
    if (argc == 1 || std::wstring_view(argv[1]) == L"--help")
    {
        std::cout << "WespExamples {GUID} autoruns\n"
                     "WespExamples {GUID} sensor-access\n"
                     "WespExamples {GUID} protected-file <NT-file>\n"
                     "WespExamples {GUID} images <NT-directory>\n"
                     "Use a registered client. Capture stops after 30 seconds or 10000 notifications.\n";
        return 0;
    }
    GUID client{};
    if (argc < 3 || std::wstring_view(argv[1]).size() != 38 || FAILED(IIDFromString(argv[1], &client)) ||
        client == GUID_NULL)
        throw std::invalid_argument("provide the registered client GUID in braces and a policy");

    edr::Report report;
    wesp::Watch watch;
    const std::wstring_view policy = argv[2];
    if (policy == L"autoruns" && argc == 3)
        edr::autoruns(watch, report);
    else if (policy == L"sensor-access" && argc == 3)
        edr::sensorAccess(watch, report);
    else if (policy == L"protected-file" && argc == 4)
        edr::protectedFile(watch, report, argv[3]);
    else if (policy == L"images" && argc == 4)
        edr::imageWatch(watch, report, argv[3]);
    else
        throw std::invalid_argument("invalid policy or arguments, see --help");

    std::cout.exceptions(std::ios::badbit | std::ios::failbit);
    try
    {
        // A partial rule set could silently remove one side of a correlation.
        watch.run(client,
                  {.duration = std::chrono::seconds{30}, .notifications = 10000, .requireAllEvents = true});
    }
    catch (...)
    {
        std::cerr << "Capture failed. Any collected records are partial.\n";
        report.write();
        throw;
    }
    report.write();
    return report.incomplete() ? 2 : 0;
}
catch (const std::exception &error)
{
    std::cerr << "WespExamples: " << error.what() << '\n';
    return 1;
}
