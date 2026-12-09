#ifndef _HIDER_H
#define _HIDER_H

#include "_global.h"
#include "TitanHide.h"

class Hider
{
public:
    static void Initialize();
    static bool ProcessData(PVOID Buffer, ULONG Size);
    static bool IsHidden(ULONG Pid, HIDE_TYPE Type);
    static bool IsProcessHidden(ULONG Pid);
    static void SetDebugFlags(ULONG Pid, ULONG Flags);
    static ULONG GetDebugFlags(ULONG Pid);
    static void ProcessTerminated(ULONG Pid);
};

#endif