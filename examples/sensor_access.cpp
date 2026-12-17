#include "edr.hpp"

namespace edr
{
namespace
{
constexpr bool sensitive(UINT32 original, UINT32 desired)
{
    // Preserve both masks. An earlier rule may have reduced requested access.
    constexpr UINT32 rights = PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME;
    return ((original | desired) & rights) != 0;
}

static_assert(sensitive(PROCESS_TERMINATE, 0));
static_assert(sensitive(0, PROCESS_SUSPEND_RESUME));
static_assert(!sensitive(PROCESS_QUERY_LIMITED_INFORMATION, SYNCHRONIZE));
} // namespace

void sensorAccess(wesp::Watch &watch, Report &report)
{
    // The observer stays alive for the capture. Its PID cannot be recycled
    // during that window. Avoid querying other processes in the callback.
    const auto sensor = GetCurrentProcessId();
    auto inspect = [sensor, &report](const wesp::Context &context, const wesp::Handle &handle) {
        if (handle.type != wesp::Target::process || handle.kernel ||
            !sensitive(handle.originalAccess, handle.desiredAccess))
            return;
        if (!handle.subjectId.value)
        {
            ++report.unclassified;
            return;
        }
        if (*handle.subjectId.value != sensor)
            return;

        // A duplicate can put a handle in a different process than the caller.
        const auto &recipient =
            context.event == wesp::Event::handleDuplicate ? handle.destinationPid : context.currentPid;
        if (!recipient.value)
        {
            ++report.unclassified;
            return;
        }
        if (*recipient.value != sensor)
            report.add(context, handle);
    };
    watch.onHandleCreate(inspect).onHandleDuplicate(inspect);
}
} // namespace edr
