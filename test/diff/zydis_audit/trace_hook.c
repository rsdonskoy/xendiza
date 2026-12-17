#include <Zydis/SharedTypes.h>
#include <Zycore/Types.h>

static int trace_encoding = -1;
static ZyanU16 trace_definition_id = 0;
static ZyanU32 trace_count = 0;
static ZyanU32 trace_fallback_count = 0;

void ZydisAuditTraceDefinition(ZydisInstructionEncoding encoding, ZyanU16 id)
{
    trace_encoding = (int)encoding;
    trace_definition_id = id;
    ++trace_count;
}

void ZydisAuditTraceFallback(void)
{
    ++trace_fallback_count;
}

void ZydisAuditTraceReset(void)
{
    trace_encoding = -1;
    trace_definition_id = 0;
    trace_count = 0;
    trace_fallback_count = 0;
}

void ZydisAuditTraceGet(int* encoding, ZyanU16* id, ZyanU32* count)
{
    if (encoding) *encoding = trace_encoding;
    if (id) *id = trace_definition_id;
    if (count) *count = trace_count;
}

ZyanU32 ZydisAuditTraceFallbackCount(void)
{
    return trace_fallback_count;
}
