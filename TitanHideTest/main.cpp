#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <Subauth.h>
#include "..\TitanHide\TitanHide.h"

//Thanks to:
//http://www.codeproject.com/Articles/30815/An-Anti-Reverse-Engineering-Guide
//http://pferrie.host22.com/papers/antidebug.pdf
//http://resources.infosecinstitute.com/anti-debugging-detecting-system-debugger/

bool CheckProcessDebugFlags()
{
    // Much easier in ASM but C/C++ looks so much better
    typedef int (WINAPI * pNtQueryInformationProcess)
    (HANDLE, UINT, PVOID, ULONG, PULONG);

    DWORD NoDebugInherit = 0;
    int Status;

    // Get NtQueryInformationProcess
    pNtQueryInformationProcess NtQIP = (pNtQueryInformationProcess)
                                       GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")),
                                               "NtQueryInformationProcess");


    Status = NtQIP(GetCurrentProcess(),
                   0x1f, // ProcessDebugFlags
                   &NoDebugInherit, sizeof(NoDebugInherit), NULL);

    if(Status != 0x00000000)
    {
        printf("NtQueryInformationProcess failed with %X\n", Status);
        return false;
    }

    if(NoDebugInherit == FALSE)
        return true;
    else
        return false;
}

bool CheckProcessDebugPort()
{
    // Much easier in ASM but C/C++ looks so much better
    typedef int (WINAPI * pNtQueryInformationProcess)
    (HANDLE, UINT, PVOID, ULONG, PULONG);

    DWORD_PTR DebugPort = 0;
    ULONG ReturnSize = 0;
    int Status;

    // Get NtQueryInformationProcess
    pNtQueryInformationProcess NtQIP = (pNtQueryInformationProcess)
                                       GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")),
                                               "NtQueryInformationProcess");

    Status = NtQIP(GetCurrentProcess(),
                   0x7, // ProcessDebugPort
                   &DebugPort, sizeof(DebugPort), &ReturnSize);

    if(Status != 0x00000000)
    {
        printf("NtQueryInformationProcess failed with %X, %u\n", Status, ReturnSize);
        return false;
    }

    if(DebugPort)
        return true;
    else
        return false;
}

bool CheckProcessDebugObjectHandle()
{
    typedef NTSTATUS(NTAPI * pNtQueryInformationProcess)
    (HANDLE, UINT, PVOID, ULONG, PULONG);

    const NTSTATUS StatusInfoLengthMismatch = (NTSTATUS)0xC0000004L;
    const NTSTATUS StatusAccessViolation = (NTSTATUS)0xC0000005L;
    const NTSTATUS StatusAccessDenied = (NTSTATUS)0xC0000022L;
    const NTSTATUS StatusPortNotSet = (NTSTATUS)0xC0000353L;
    const NTSTATUS StatusDatatypeMisalignment = (NTSTATUS)0x80000002L;
    const ULONG SentinelReturnLength = 0xB6B6B6B6;
    BOOL IsWow64 = FALSE;
#ifndef _WIN64
    IsWow64Process(GetCurrentProcess(), &IsWow64);
#endif
    // The WOW64 thunk leaves -(LONG)sizeof(ULONG) when the native call does not
    // write ReturnLength; native x86 and x64 leave the caller's sentinel intact.
    const ULONG UnwrittenReturnLength = IsWow64
                                        ? (ULONG)-(LONG)sizeof(ULONG)
                                        : SentinelReturnLength;
    const ULONG_PTR SentinelHandle = (ULONG_PTR)-1;

    pNtQueryInformationProcess NtQIP = (pNtQueryInformationProcess)
                                       GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")),
                                               "NtQueryInformationProcess");
    if(NtQIP == nullptr)
        return false;

    bool Detected = false;
    ULONG_PTR DebugHandle = SentinelHandle;
    ULONG ReturnSize = SentinelReturnLength;

    // Length validation happens before all handle and buffer validation. It does
    // not write either output, including ReturnLength.
    const ULONG InvalidLengths[] = { sizeof(DebugHandle) - 1, sizeof(DebugHandle) + 1 };
    for(ULONG Length : InvalidLengths)
    {
        DebugHandle = SentinelHandle;
        ReturnSize = SentinelReturnLength;
        NTSTATUS Status = NtQIP(GetCurrentProcess(),
                                30, // ProcessDebugObjectHandle
                                &DebugHandle,
                                Length,
                                &ReturnSize);
        if(Status != StatusInfoLengthMismatch ||
                DebugHandle != SentinelHandle ||
                ReturnSize != UnwrittenReturnLength)
        {
            printf("ProcessDebugObjectHandle length contract mismatch: %08X, %p, %08X, %u\n",
                   Status, (PVOID)DebugHandle, ReturnSize, Length);
            Detected = true;
        }
    }

    // A null output with the exact length is probed after process-handle access.
    ReturnSize = SentinelReturnLength;
    NTSTATUS Status = NtQIP(GetCurrentProcess(),
                            30,
                            nullptr,
                            sizeof(DebugHandle),
                            &ReturnSize);
    if(Status != StatusAccessViolation || ReturnSize != UnwrittenReturnLength)
    {
        printf("ProcessDebugObjectHandle null-buffer contract mismatch: %08X, %08X\n", Status, ReturnSize);
        Detected = true;
    }

#ifdef _WIN64
    __declspec(align(8)) unsigned char Output[sizeof(HANDLE) + 8];
    HANDLE LimitedProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,
                                        FALSE,
                                        GetCurrentProcessId());
    if(LimitedProcess != nullptr)
    {
        memset(Output, 0xA5, sizeof(Output));
        ReturnSize = SentinelReturnLength;
        Status = NtQIP(LimitedProcess,
                       30,
                       Output + 1,
                       sizeof(HANDLE),
                       &ReturnSize);
        if(Status != StatusDatatypeMisalignment || ReturnSize != SentinelReturnLength)
        {
            printf("ProcessDebugObjectHandle validation-order mismatch: %08X\n", Status);
            Detected = true;
        }

        memset(Output, 0xA5, sizeof(Output));
        ReturnSize = SentinelReturnLength;
        Status = NtQIP(LimitedProcess,
                       30,
                       nullptr,
                       sizeof(HANDLE),
                       &ReturnSize);
        if(Status != StatusAccessDenied || ReturnSize != SentinelReturnLength)
        {
            printf("ProcessDebugObjectHandle limited null-buffer mismatch: %08X\n", Status);
            Detected = true;
        }

        ReturnSize = SentinelReturnLength;
        Status = NtQIP(LimitedProcess,
                       30,
                       (PVOID)(ULONG_PTR)-4096,
                       sizeof(HANDLE),
                       &ReturnSize);
        if(Status != StatusAccessViolation || ReturnSize != SentinelReturnLength)
        {
            printf("ProcessDebugObjectHandle kernel-buffer order mismatch: %08X\n", Status);
            Detected = true;
        }

        PVOID ReadOnlyPage = VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        if(ReadOnlyPage != nullptr)
        {
            memset(Output, 0xA5, sizeof(Output));
            Status = NtQIP(LimitedProcess,
                           30,
                           Output,
                           sizeof(HANDLE),
                           (PULONG)ReadOnlyPage);
            if(Status != StatusAccessViolation)
            {
                printf("ProcessDebugObjectHandle return-length probe order mismatch: %08X\n", Status);
                Detected = true;
            }
            VirtualFree(ReadOnlyPage, 0, MEM_RELEASE);
        }

        memset(Output, 0xA5, sizeof(Output));
        ReturnSize = SentinelReturnLength;
        Status = NtQIP(LimitedProcess,
                       30,
                       Output,
                       sizeof(HANDLE),
                       &ReturnSize);
        if(Status != StatusAccessDenied || ReturnSize != SentinelReturnLength)
        {
            printf("ProcessDebugObjectHandle access contract mismatch: %08X\n", Status);
            Detected = true;
        }
        CloseHandle(LimitedProcess);
    }

    // Native x64 requires four-byte rather than pointer-size alignment.
    memset(Output, 0xA5, sizeof(Output));
    ReturnSize = SentinelReturnLength;
    Status = NtQIP(GetCurrentProcess(),
                   30,
                   Output + 4,
                   sizeof(HANDLE),
                   &ReturnSize);
    ULONG_PTR UnalignedHandle = SentinelHandle;
    memcpy(&UnalignedHandle, Output + 4, sizeof(UnalignedHandle));
    if(Status == STATUS_SUCCESS && UnalignedHandle != 0 && UnalignedHandle != SentinelHandle)
        CloseHandle((HANDLE)UnalignedHandle);
    if(Status != StatusPortNotSet || UnalignedHandle != 0 || ReturnSize != sizeof(HANDLE))
    {
        printf("ProcessDebugObjectHandle alignment contract mismatch: %08X\n", Status);
        Detected = true;
    }
#endif

    DebugHandle = SentinelHandle;
    ReturnSize = SentinelReturnLength;
    Status = NtQIP(GetCurrentProcess(),
                   30,
                   &DebugHandle,
                   sizeof(DebugHandle),
                   &ReturnSize);
    if(Status == STATUS_SUCCESS)
    {
        if(DebugHandle != 0 && DebugHandle != SentinelHandle)
            CloseHandle((HANDLE)DebugHandle);
        return true;
    }
    if(Status != StatusPortNotSet || ReturnSize != sizeof(HANDLE) ||
            (!IsWow64 && DebugHandle != 0))
    {
        printf("ProcessDebugObjectHandle result contract mismatch: %08X, %u\n", Status, ReturnSize);
        Detected = true;
    }

    // The output is written before ReturnLength. This order is observable when
    // both pointers overlap.
    DebugHandle = SentinelHandle;
    Status = NtQIP(GetCurrentProcess(),
                   30,
                   &DebugHandle,
                   sizeof(DebugHandle),
                   (PULONG)&DebugHandle);
    if(Status != StatusPortNotSet || DebugHandle != sizeof(HANDLE))
    {
        printf("ProcessDebugObjectHandle overlap contract mismatch: %08X\n", Status);
        Detected = true;
    }

    return Detected;
}

bool HideFromDebugger()
{
    typedef NTSTATUS(NTAPI * NT_SET_INFORMATION_THREAD)(
        IN HANDLE ThreadHandle,
        IN ULONG ThreadInformationClass,
        IN PVOID ThreadInformation,
        IN ULONG ThreadInformationLength
    );
    NT_SET_INFORMATION_THREAD NtSIT = (NT_SET_INFORMATION_THREAD)
                                      GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")),
                                              "NtSetInformationThread");
    return NT_SUCCESS(NtSIT(GetCurrentThread(),
                            0x11, //ThreadHideFromDebugger
                            0,
                            0));
}

static DWORD WINAPI ContractThreadProc(PVOID)
{
    return 0;
}

struct SELF_QUERY_HIDE_CONTEXT
{
    NTSTATUS Status;
    BOOLEAN Hidden;
    ULONG ReturnLength;
};

static DWORD WINAPI SelfQueryHideThreadProc(PVOID Parameter)
{
    typedef NTSTATUS(NTAPI * NT_QUERY_INFORMATION_THREAD)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);
    SELF_QUERY_HIDE_CONTEXT* Context = (SELF_QUERY_HIDE_CONTEXT*)Parameter;
    NT_QUERY_INFORMATION_THREAD NtQIT = (NT_QUERY_INFORMATION_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryInformationThread");
    if(NtQIT == nullptr)
        return 1;
    Context->Hidden = FALSE;
    Context->ReturnLength = 0;
    Context->Status = NtQIT(GetCurrentThread(),
                            0x11,
                            &Context->Hidden,
                            sizeof(Context->Hidden),
                            &Context->ReturnLength);
    return 0;
}

bool CheckThreadHideFromDebuggerContract()
{
    typedef NTSTATUS(NTAPI * NT_QUERY_INFORMATION_THREAD)(
        HANDLE, ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS(NTAPI * NT_SET_INFORMATION_THREAD)(
        HANDLE, ULONG, PVOID, ULONG);
    typedef NTSTATUS(NTAPI * NT_CREATE_THREAD_EX)(
        PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG,
        SIZE_T, SIZE_T, SIZE_T, PVOID);

    NT_QUERY_INFORMATION_THREAD NtQIT = (NT_QUERY_INFORMATION_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryInformationThread");
    NT_SET_INFORMATION_THREAD NtSIT = (NT_SET_INFORMATION_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtSetInformationThread");
    NT_CREATE_THREAD_EX NtCTE = (NT_CREATE_THREAD_EX)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtCreateThreadEx");
    if(NtQIT == nullptr || NtSIT == nullptr || NtCTE == nullptr)
        return false;

    HANDLE Thread = CreateThread(nullptr, 0, ContractThreadProc, nullptr, CREATE_SUSPENDED, nullptr);
    if(Thread == nullptr)
        return false;

    bool Detected = false;
    BOOLEAN Hidden = TRUE;
    ULONG ReturnLength = 0;
    NTSTATUS Status = NtQIT(Thread, 0x11, &Hidden, sizeof(Hidden), &ReturnLength);
    if(!NT_SUCCESS(Status) || Hidden != FALSE || ReturnLength != sizeof(Hidden))
    {
        printf("ThreadHideFromDebugger initial-state mismatch: %08X, %u, %u\n",
               Status, Hidden, ReturnLength);
        Detected = true;
    }

    Status = NtSIT(Thread, 0x11, nullptr, 0);
    if(!NT_SUCCESS(Status))
    {
        printf("ThreadHideFromDebugger set failed: %08X\n", Status);
        Detected = true;
    }

    Hidden = FALSE;
    ReturnLength = 0;
    Status = NtQIT(Thread, 0x11, &Hidden, sizeof(Hidden), &ReturnLength);
    if(!NT_SUCCESS(Status) || Hidden != TRUE || ReturnLength != sizeof(Hidden))
    {
        printf("ThreadHideFromDebugger virtual-state mismatch: %08X, %u, %u\n",
               Status, Hidden, ReturnLength);
        Detected = true;
    }

    TerminateThread(Thread, 0);
    WaitForSingleObject(Thread, INFINITE);
    Hidden = FALSE;
    ReturnLength = 0;
    Status = NtQIT(Thread, 0x11, &Hidden, sizeof(Hidden), &ReturnLength);
    if(!NT_SUCCESS(Status) || Hidden != TRUE || ReturnLength != sizeof(Hidden))
    {
        printf("Exited ThreadHideFromDebugger state mismatch: %08X, %u, %u\n",
               Status, Hidden, ReturnLength);
        Detected = true;
    }
    CloseHandle(Thread);

    // A thread created with the hide flag has the same observable state as one
    // hidden later through NtSetInformationThread.
    const ULONG ThreadCreateFlagsCreateSuspended = 0x1;
    const ULONG ThreadCreateFlagsHideFromDebugger = 0x4;
    Thread = nullptr;
    Status = NtCTE(&Thread,
                   THREAD_ALL_ACCESS,
                   nullptr,
                   GetCurrentProcess(),
                   (PVOID)ContractThreadProc,
                   nullptr,
                   ThreadCreateFlagsCreateSuspended | ThreadCreateFlagsHideFromDebugger,
                   0,
                   0,
                   0,
                   nullptr);
    if(!NT_SUCCESS(Status) || Thread == nullptr)
    {
        printf("NtCreateThreadEx hide-state setup failed: %08X\n", Status);
        return true;
    }

    Hidden = FALSE;
    ReturnLength = 0;
    Status = NtQIT(Thread, 0x11, &Hidden, sizeof(Hidden), &ReturnLength);
    if(!NT_SUCCESS(Status) || Hidden != TRUE || ReturnLength != sizeof(Hidden))
    {
        printf("NtCreateThreadEx hide-state mismatch: %08X, %u, %u\n",
               Status, Hidden, ReturnLength);
        Detected = true;
    }

    TerminateThread(Thread, 0);
    CloseHandle(Thread);

    // A non-suspended thread created with the hide flag must observe its hidden
    // state immediately on entry, regardless of the caller's handle access mask.
    // WOW64's NtCreateThreadEx thunk internally suspends/resumes the new thread,
    // so reduced masks without THREAD_SUSPEND_RESUME only apply on native OSes.
    BOOL IsWow64 = FALSE;
#ifndef _WIN64
    IsWow64Process(GetCurrentProcess(), &IsWow64);
#endif
    const ACCESS_MASK RunningAccessMasks[] = { THREAD_ALL_ACCESS, SYNCHRONIZE };
    const ULONG RunningAccessCount = IsWow64 ? 1 : ARRAYSIZE(RunningAccessMasks);
    for(ULONG i = 0; i < RunningAccessCount; i++)
    {
        const ACCESS_MASK AccessMask = RunningAccessMasks[i];
        SELF_QUERY_HIDE_CONTEXT SelfQuery = {};
        Thread = nullptr;
        Status = NtCTE(&Thread,
                       AccessMask,
                       nullptr,
                       GetCurrentProcess(),
                       (PVOID)SelfQueryHideThreadProc,
                       &SelfQuery,
                       ThreadCreateFlagsHideFromDebugger,
                       0,
                       0,
                       0,
                       nullptr);
        if(!NT_SUCCESS(Status) || Thread == nullptr)
        {
            printf("NtCreateThreadEx running hide-state setup failed (access=%08X): %08X\n",
                   AccessMask, Status);
            return true;
        }

        WaitForSingleObject(Thread, INFINITE);
        CloseHandle(Thread);
        if(!NT_SUCCESS(SelfQuery.Status) ||
                SelfQuery.Hidden != TRUE ||
                SelfQuery.ReturnLength != sizeof(SelfQuery.Hidden))
        {
            printf("NtCreateThreadEx running hide-state mismatch (access=%08X): %08X, %u, %u\n",
                   AccessMask, SelfQuery.Status, SelfQuery.Hidden, SelfQuery.ReturnLength);
            Detected = true;
        }
    }
    return Detected;
}

bool CheckGetContextFailureContract()
{
    typedef NTSTATUS(NTAPI * NT_GET_CONTEXT_THREAD)(HANDLE, PCONTEXT);
    typedef NTSTATUS(NTAPI * NT_SET_CONTEXT_THREAD)(HANDLE, PCONTEXT);
    NT_GET_CONTEXT_THREAD NtGCT = (NT_GET_CONTEXT_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtGetContextThread");
    NT_SET_CONTEXT_THREAD NtSCT = (NT_SET_CONTEXT_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtSetContextThread");
    if(NtGCT == nullptr || NtSCT == nullptr)
        return false;

    bool Detected = false;
    HANDLE LimitedThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION,
                                      FALSE,
                                      GetCurrentThreadId());
    if(LimitedThread != nullptr)
    {
        __declspec(align(16)) CONTEXT Context;
        memset(&Context, 0xA5, sizeof(Context));
        Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        CONTEXT OriginalContext;
        memcpy(&OriginalContext, &Context, sizeof(Context));

        NTSTATUS Status = NtGCT(LimitedThread, &Context);
        CloseHandle(LimitedThread);

        const NTSTATUS StatusAccessDenied = (NTSTATUS)0xC0000022L;
        if(Status != StatusAccessDenied || memcmp(&Context, &OriginalContext, sizeof(Context)) != 0)
        {
            printf("NtGetContextThread failure contract mismatch: %08X\n", Status);
            Detected = true;
        }
    }

    // Native x64 NtGetContextThread(CONTEXT_DEBUG_REGISTERS) writes Dr0..Dr3,
    // Dr6, Dr7, and LastBranch/LastException RIP fields while leaving
    // DebugControl untouched.
    {
        __declspec(align(16)) CONTEXT Context;
        memset(&Context, 0xA5, sizeof(Context));
        Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        NTSTATUS Status = NtGCT(GetCurrentThread(), &Context);
        if(!NT_SUCCESS(Status) ||
                Context.Dr0 != 0 || Context.Dr1 != 0 || Context.Dr2 != 0 ||
                Context.Dr3 != 0 || Context.Dr6 != 0 || Context.Dr7 != 0)
        {
            printf("NtGetContextThread debug register contract mismatch: %08X\n", Status);
            Detected = true;
        }
#ifdef _WIN64
        const DWORD64 Sentinel64 = 0xA5A5A5A5A5A5A5A5ULL;
        if(Context.DebugControl != Sentinel64 ||
                Context.LastBranchToRip != 0 ||
                Context.LastBranchFromRip != 0 ||
                Context.LastExceptionToRip != 0 ||
                Context.LastExceptionFromRip != 0)
        {
            printf("NtGetContextThread LBR/DebugControl contract mismatch\n");
            Detected = true;
        }
#endif
    }

    // NtSetContextThread accepts a read-only CONTEXT input buffer. A hook must
    // strip CONTEXT_DEBUG_REGISTERS without faulting on PAGE_READONLY memory
    // and preserve native alignment errors.
    unsigned char* Page = (unsigned char*)VirtualAlloc(
                              nullptr, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if(Page != nullptr)
    {
        CONTEXT* ReadOnlyContext = (CONTEXT*)Page;
        memset(ReadOnlyContext, 0, sizeof(CONTEXT));
        ReadOnlyContext->ContextFlags = CONTEXT_DEBUG_REGISTERS;
        DWORD OldProtect = 0;
        if(VirtualProtect(Page, 4096, PAGE_READONLY, &OldProtect))
        {
            NTSTATUS Status = NtSCT(GetCurrentThread(), ReadOnlyContext);
            if(!NT_SUCCESS(Status))
            {
                printf("NtSetContextThread PAGE_READONLY contract mismatch: %08X\n", Status);
                Detected = true;
            }

            // Misaligned CONTEXT pointer must return STATUS_DATATYPE_MISALIGNMENT.
            const NTSTATUS StatusDatatypeMisalignment = (NTSTATUS)0x80000002L;
            Status = NtSCT(GetCurrentThread(), (PCONTEXT)(Page + 1));
            if(Status != StatusDatatypeMisalignment)
            {
                printf("NtSetContextThread misalignment contract mismatch: %08X\n", Status);
                Detected = true;
            }
        }
        VirtualFree(Page, 0, MEM_RELEASE);
    }

    // CONTEXT_ALL | CONTEXT_XSTATE requires copying the full CONTEXT_EX region
    // (including aligned XState payload), both for writable and read-only buffers.
    DWORD ExtendedSize = 0;
    const DWORD ExtendedFlags = CONTEXT_ALL | CONTEXT_XSTATE;
    if(!InitializeContext(nullptr, ExtendedFlags, nullptr, &ExtendedSize) &&
            GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
            ExtendedSize > sizeof(CONTEXT))
    {
        SIZE_T AllocSize = ((SIZE_T)ExtendedSize + 4095) & ~(SIZE_T)4095;
        PVOID ExtendedBuffer = VirtualAlloc(
                                   nullptr, AllocSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if(ExtendedBuffer != nullptr)
        {
            PCONTEXT ExtendedContext = nullptr;
            if(InitializeContext(ExtendedBuffer, ExtendedFlags, &ExtendedContext, &ExtendedSize))
            {
                HANDLE SuspendedThread = CreateThread(
                                             nullptr, 0, ContractThreadProc, nullptr, CREATE_SUSPENDED, nullptr);
                if(SuspendedThread != nullptr)
                {
                    NTSTATUS Status = NtGCT(SuspendedThread, ExtendedContext);
                    if(!NT_SUCCESS(Status))
                    {
                        printf("NtGetContextThread(CONTEXT_XSTATE) setup failed: %08X\n", Status);
                        Detected = true;
                    }
                    else
                    {
                        ExtendedContext->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
                        Status = NtSCT(SuspendedThread, ExtendedContext);
                        if(!NT_SUCCESS(Status))
                        {
                            printf("NtSetContextThread(CONTEXT_XSTATE) writable mismatch: %08X\n", Status);
                            Detected = true;
                        }

                        DWORD OldProtect = 0;
                        if(VirtualProtect(ExtendedBuffer, AllocSize, PAGE_READONLY, &OldProtect))
                        {
                            Status = NtSCT(SuspendedThread, ExtendedContext);
                            if(!NT_SUCCESS(Status))
                            {
                                printf("NtSetContextThread(CONTEXT_XSTATE) PAGE_READONLY mismatch: %08X\n", Status);
                                Detected = true;
                            }
                        }
                    }
                    TerminateThread(SuspendedThread, 0);
                    CloseHandle(SuspendedThread);
                }
            }
            VirtualFree(ExtendedBuffer, 0, MEM_RELEASE);
        }
    }

    // Guest debug register round-trip (#44): NtSetContextThread followed by
    // NtGetContextThread must reflect sanitized DR0..DR3/DR6/DR7 and clear back
    // to zero when disabled, without disturbing any active debugger HWBP.
    {
        volatile ULONG DummyTarget = 0;
        __declspec(align(16)) CONTEXT SetCtx;
        memset(&SetCtx, 0, sizeof(SetCtx));
        SetCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        SetCtx.Dr0 = (ULONG_PTR)&DummyTarget;
#ifdef _WIN64
        SetCtx.Dr1 = 0xFFFFF80000001000ULL;
        const DWORD64 ExpectedDr7 = 0x401ULL;
#else
        SetCtx.Dr1 = 0;
        const DWORD ExpectedDr7 = 0x1UL;
#endif
        SetCtx.Dr6 = 0;
        SetCtx.Dr7 = 1;

        NTSTATUS Status = NtSCT(GetCurrentThread(), &SetCtx);
        if(!NT_SUCCESS(Status))
        {
            printf("NtSetContextThread DR round-trip set failed: %08X\n", Status);
            Detected = true;
        }
        else
        {
            __declspec(align(16)) CONTEXT GetCtx;
            memset(&GetCtx, 0xA5, sizeof(GetCtx));
            GetCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            Status = NtGCT(GetCurrentThread(), &GetCtx);
            if(!NT_SUCCESS(Status) ||
                    GetCtx.Dr0 != (ULONG_PTR)&DummyTarget ||
                    GetCtx.Dr1 != 0 ||
                    GetCtx.Dr6 != 0xFFFF0FF0UL ||
                    GetCtx.Dr7 != ExpectedDr7)
            {
                printf("NtGetContextThread DR round-trip mismatch: st=%08X dr0=%p dr1=%p dr6=%llX dr7=%llX\n",
                       Status,
                       (void*)(ULONG_PTR)GetCtx.Dr0,
                       (void*)(ULONG_PTR)GetCtx.Dr1,
                       (unsigned long long)GetCtx.Dr6,
                       (unsigned long long)GetCtx.Dr7);
                Detected = true;
            }

            // Clearing DR7/DR0 must reset readback to zero.
            memset(&SetCtx, 0, sizeof(SetCtx));
            SetCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            Status = NtSCT(GetCurrentThread(), &SetCtx);
            if(!NT_SUCCESS(Status))
            {
                printf("NtSetContextThread DR clear failed: %08X\n", Status);
                Detected = true;
            }
            else
            {
                memset(&GetCtx, 0xA5, sizeof(GetCtx));
                GetCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                Status = NtGCT(GetCurrentThread(), &GetCtx);
                if(!NT_SUCCESS(Status) ||
                        GetCtx.Dr0 != 0 || GetCtx.Dr6 != 0 || GetCtx.Dr7 != 0)
                {
                    printf("NtGetContextThread DR clear mismatch: st=%08X dr0=%p dr6=%llX dr7=%llX\n",
                           Status,
                           (void*)(ULONG_PTR)GetCtx.Dr0,
                           (unsigned long long)GetCtx.Dr6,
                           (unsigned long long)GetCtx.Dr7);
                    Detected = true;
                }
            }
        }
    }

    return Detected;
}

bool CheckProcessDebugFlagsContract()
{
    typedef NTSTATUS(NTAPI * pNtQueryInformationProcess)(HANDLE, UINT, PVOID, ULONG, PULONG);
    typedef NTSTATUS(NTAPI * pNtSetInformationProcess)(HANDLE, UINT, PVOID, ULONG);
    pNtQueryInformationProcess NtQIP = (pNtQueryInformationProcess)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryInformationProcess");
    pNtSetInformationProcess NtSIP = (pNtSetInformationProcess)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtSetInformationProcess");
    if(NtQIP == nullptr || NtSIP == nullptr)
        return false;

    const UINT ProcessDebugFlagsClass = 0x1F;
    const NTSTATUS StatusInvalidParameter = (NTSTATUS)0xC000000DL;
    bool Detected = false;

    ULONG Value = 0;
    ULONG ReturnLength = 0;
    NTSTATUS Status = NtQIP(GetCurrentProcess(), ProcessDebugFlagsClass, &Value, sizeof(Value), &ReturnLength);
    if(!NT_SUCCESS(Status) || Value != TRUE || ReturnLength != sizeof(Value))
    {
        printf("ProcessDebugFlags initial contract mismatch: %08X, %u, %u\n", Status, Value, ReturnLength);
        Detected = true;
    }

    ULONG InvalidValue = 2;
    Status = NtSIP(GetCurrentProcess(), ProcessDebugFlagsClass, &InvalidValue, sizeof(InvalidValue));
    if(Status != StatusInvalidParameter)
    {
        printf("ProcessDebugFlags invalid-set contract mismatch: %08X\n", Status);
        Detected = true;
    }

    // Setting NoDebugInherit to 0 must be reflected in subsequent queries.
    ULONG ZeroValue = 0;
    Status = NtSIP(GetCurrentProcess(), ProcessDebugFlagsClass, &ZeroValue, sizeof(ZeroValue));
    if(!NT_SUCCESS(Status))
    {
        printf("ProcessDebugFlags set(0) failed: %08X\n", Status);
        Detected = true;
    }
    else
    {
        Value = 0xFFFFFFFF;
        ReturnLength = 0;
        Status = NtQIP(GetCurrentProcess(), ProcessDebugFlagsClass, &Value, sizeof(Value), &ReturnLength);
        if(!NT_SUCCESS(Status) || Value != 0 || ReturnLength != sizeof(Value))
        {
            printf("ProcessDebugFlags set(0) round-trip mismatch: %08X, %u, %u\n", Status, Value, ReturnLength);
            Detected = true;
        }

        ULONG OneValue = 1;
        Status = NtSIP(GetCurrentProcess(), ProcessDebugFlagsClass, &OneValue, sizeof(OneValue));
        if(!NT_SUCCESS(Status))
        {
            printf("ProcessDebugFlags restore(1) failed: %08X\n", Status);
            Detected = true;
        }
        else
        {
            Value = 0;
            Status = NtQIP(GetCurrentProcess(), ProcessDebugFlagsClass, &Value, sizeof(Value), &ReturnLength);
            if(!NT_SUCCESS(Status) || Value != 1 || ReturnLength != sizeof(Value))
            {
                printf("ProcessDebugFlags restore(1) round-trip mismatch: %08X, %u, %u\n", Status, Value, ReturnLength);
                Detected = true;
            }
        }
    }

    // Verify ProcessDebugPort (7) native contracts: value=0, ReturnLength,
    // overlap order, and access-denied on PROCESS_QUERY_LIMITED_INFORMATION.
    {
        const UINT ProcessDebugPortClass = 7;
        const NTSTATUS StatusAccessDenied = (NTSTATUS)0xC0000022L;
        ULONG_PTR DebugPort = (ULONG_PTR)-1;
        ReturnLength = 0;
        Status = NtQIP(GetCurrentProcess(), ProcessDebugPortClass, &DebugPort, sizeof(DebugPort), &ReturnLength);
        if(!NT_SUCCESS(Status) || DebugPort != 0 || ReturnLength != sizeof(DebugPort))
        {
            printf("ProcessDebugPort contract mismatch: %08X, %p, %u\n", Status, (void*)DebugPort, ReturnLength);
            Detected = true;
        }

        DebugPort = (ULONG_PTR)-1;
        Status = NtQIP(GetCurrentProcess(), ProcessDebugPortClass, &DebugPort, sizeof(DebugPort), (PULONG)&DebugPort);
        if(!NT_SUCCESS(Status) || DebugPort != sizeof(DebugPort))
        {
            printf("ProcessDebugPort overlap contract mismatch: %08X, %p\n", Status, (void*)DebugPort);
            Detected = true;
        }

        HANDLE LimitedProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
        if(LimitedProcess != nullptr)
        {
            DebugPort = (ULONG_PTR)-1;
            Status = NtQIP(LimitedProcess, ProcessDebugPortClass, &DebugPort, sizeof(DebugPort), &ReturnLength);
            CloseHandle(LimitedProcess);
            if(Status != StatusAccessDenied || DebugPort != (ULONG_PTR)-1)
            {
                printf("ProcessDebugPort limited-handle contract mismatch: %08X\n", Status);
                Detected = true;
            }
        }
    }

    return Detected;
}

bool CheckHandleTracingAndCloseContract()
{
    typedef NTSTATUS(NTAPI * pNtSetInformationProcess)(HANDLE, UINT, PVOID, ULONG);
    typedef NTSTATUS(NTAPI * pNtClose)(HANDLE);
    typedef NTSTATUS(NTAPI * pNtDuplicateObject)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);

    pNtSetInformationProcess NtSIP = (pNtSetInformationProcess)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtSetInformationProcess");
    pNtClose NtClo = (pNtClose)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtClose");
    pNtDuplicateObject NtDup = (pNtDuplicateObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtDuplicateObject");
    if(NtSIP == nullptr || NtClo == nullptr || NtDup == nullptr)
        return false;

    const UINT ProcessHandleTracingClass = 32;
    const NTSTATUS StatusInvalidHandle = (NTSTATUS)0xC0000008L;
    const NTSTATUS StatusHandleNotClosable = (NTSTATUS)0xC0000235L;
    bool Detected = false;

    HANDLE ProtectedEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    if(ProtectedEvent == nullptr)
        return false;
    SetHandleInformation(ProtectedEvent, HANDLE_FLAG_PROTECT_FROM_CLOSE, HANDLE_FLAG_PROTECT_FROM_CLOSE);

    // 1. With ProcessHandleTracing enabled, native Windows raises exceptions on
    //    both invalid and protected handle closes even when not debugged.
    ULONG TraceEnableFlags = 0;
    NTSTATUS Status = NtSIP(GetCurrentProcess(),
                            ProcessHandleTracingClass,
                            &TraceEnableFlags,
                            sizeof(TraceEnableFlags));
    if(NT_SUCCESS(Status))
    {
        bool InvalidRaised = false;
        __try
        {
            NtClo((HANDLE)(ULONG_PTR)0x12345678);
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            InvalidRaised = (GetExceptionCode() == StatusInvalidHandle);
        }
        if(!InvalidRaised)
        {
            printf("ProcessHandleTracing invalid NtClose exception suppressed\n");
            Detected = true;
        }

        bool ProtectedRaised = false;
        __try
        {
            NtClo(ProtectedEvent);
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            ProtectedRaised = (GetExceptionCode() == StatusHandleNotClosable);
        }
        if(!ProtectedRaised)
        {
            printf("ProcessHandleTracing protected NtClose exception suppressed\n");
            Detected = true;
        }

        // Disable handle tracing before normal close tests.
        NtSIP(GetCurrentProcess(), ProcessHandleTracingClass, &TraceEnableFlags, 0);
    }

    // 2. With handle tracing disabled, invalid and protected closes must return
    //    status codes without raising exceptions, and DUPLICATE_CLOSE_SOURCE on
    //    a protected handle must not raise.
    __try
    {
        Status = NtClo((HANDLE)(ULONG_PTR)0x12345678);
        if(Status != StatusInvalidHandle)
        {
            printf("NtClose invalid handle status mismatch: %08X\n", Status);
            Detected = true;
        }
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        printf("NtClose invalid handle raised exception %08X\n", GetExceptionCode());
        Detected = true;
    }

    __try
    {
        Status = NtClo(ProtectedEvent);
        if(Status != StatusHandleNotClosable)
        {
            printf("NtClose protected handle status mismatch: %08X\n", Status);
            Detected = true;
        }
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        printf("NtClose protected handle raised exception %08X\n", GetExceptionCode());
        Detected = true;
    }

    HANDLE DuplicatedEvent = nullptr;
    __try
    {
        Status = NtDup(GetCurrentProcess(),
                       ProtectedEvent,
                       GetCurrentProcess(),
                       &DuplicatedEvent,
                       0,
                       0,
                       DUPLICATE_CLOSE_SOURCE);
        if(!NT_SUCCESS(Status) || DuplicatedEvent == nullptr)
        {
            printf("NtDuplicateObject(DUPLICATE_CLOSE_SOURCE) protected mismatch: %08X\n", Status);
            Detected = true;
        }
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        printf("NtDuplicateObject(DUPLICATE_CLOSE_SOURCE) raised exception %08X\n", GetExceptionCode());
        Detected = true;
    }

    if(DuplicatedEvent != nullptr)
        CloseHandle(DuplicatedEvent);
    SetHandleInformation(ProtectedEvent, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0);
    CloseHandle(ProtectedEvent);
    return Detected;
}

typedef struct _OBJECT_TYPE_INFORMATION
{
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} OBJECT_TYPE_INFORMATION, *POBJECT_TYPE_INFORMATION;

typedef struct _OBJECT_ALL_INFORMATION
{
    ULONG NumberOfObjects;
    OBJECT_TYPE_INFORMATION ObjectTypeInformation[1];
} OBJECT_ALL_INFORMATION, *POBJECT_ALL_INFORMATION;

typedef enum _OBJECT_INFORMATION_CLASS
{
    ObjectBasicInformation,
    ObjectNameInformation,
    ObjectTypeInformation,
    ObjectTypesInformation,
    ObjectDataInformation
} OBJECT_INFORMATION_CLASS, *POBJECT_INFORMATION_CLASS;

typedef struct _TEST_OBJECT_ATTRIBUTES
{
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} TEST_OBJECT_ATTRIBUTES, *PTEST_OBJECT_ATTRIBUTES;

bool CheckSystemHandleDebugObjectContract()
{
    typedef NTSTATUS(NTAPI * pNtCreateDebugObject)(PHANDLE, ULONG, PTEST_OBJECT_ATTRIBUTES, ULONG);
    typedef NTSTATUS(NTAPI * pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
    typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

    pNtCreateDebugObject NtCDO = (pNtCreateDebugObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtCreateDebugObject");
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQuerySystemInformation");
    pNtQueryObject NtQO = (pNtQueryObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryObject");
    if(NtCDO == nullptr || NtQSI == nullptr || NtQO == nullptr)
        return false;

    struct TEST_SYSTEM_HANDLE_ENTRY
    {
        USHORT UniqueProcessId;
        USHORT CreatorBackTraceIndex;
        UCHAR ObjectTypeIndex;
        UCHAR HandleAttributes;
        USHORT HandleValue;
        PVOID Object;
        ULONG GrantedAccess;
    };
    struct TEST_SYSTEM_HANDLE_INFO
    {
        ULONG NumberOfHandles;
        TEST_SYSTEM_HANDLE_ENTRY Handles[1];
    };
    struct TEST_SYSTEM_HANDLE_ENTRY_EX
    {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct TEST_SYSTEM_HANDLE_INFO_EX
    {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        TEST_SYSTEM_HANDLE_ENTRY_EX Handles[1];
    };

    auto QueryHandleSnapshot = [&](ULONG InfoClass, ULONG* OutReturnLength) -> PVOID
    {
        ULONG Size = 64 * 1024;
        for(ULONG Attempt = 0; Attempt < 12; Attempt++)
        {
            PVOID Buffer = HeapAlloc(GetProcessHeap(), 0, Size);
            if(Buffer == nullptr)
                return nullptr;
            ULONG RetLen = 0;
            NTSTATUS St = NtQSI(InfoClass, Buffer, Size, &RetLen);
            if(St == (NTSTATUS)0xC0000004L)
            {
                HeapFree(GetProcessHeap(), 0, Buffer);
                Size = RetLen > Size ? RetLen + (64 * 1024) : Size * 2;
                if(Size > 64 * 1024 * 1024)
                    return nullptr;
                continue;
            }
            if(!NT_SUCCESS(St))
            {
                HeapFree(GetProcessHeap(), 0, Buffer);
                return nullptr;
            }
            *OutReturnLength = RetLen;
            return Buffer;
        }
        return nullptr;
    };

    // Learn DebugObject's ObjectTypeIndex using a temporary owned handle.
    TEST_OBJECT_ATTRIBUTES ObjAttr = { sizeof(TEST_OBJECT_ATTRIBUTES) };
    HANDLE TempDebugObj = nullptr;
    NTSTATUS Status = NtCDO(&TempDebugObj, 0x000F000F, &ObjAttr, 0);
    if(!NT_SUCCESS(Status) || TempDebugObj == nullptr)
        return false;

    bool Detected = false;
    USHORT DebugObjectTypeIndex = 0xFFFF;
    ULONG RetLenEx = 0;
    TEST_SYSTEM_HANDLE_INFO_EX* OwnedEx =
        (TEST_SYSTEM_HANDLE_INFO_EX*)QueryHandleSnapshot(64, &RetLenEx);
    if(OwnedEx == nullptr)
    {
        CloseHandle(TempDebugObj);
        return false;
    }

    const ULONG_PTR SelfPid = (ULONG_PTR)GetCurrentProcessId();
    ULONG OwnedCountEx = 0;
    for(ULONG_PTR i = 0; i < OwnedEx->NumberOfHandles; i++)
    {
        if(OwnedEx->Handles[i].UniqueProcessId == SelfPid &&
                OwnedEx->Handles[i].HandleValue == (ULONG_PTR)TempDebugObj)
        {
            DebugObjectTypeIndex = OwnedEx->Handles[i].ObjectTypeIndex;
            OwnedCountEx++;
        }
    }
    const SIZE_T ExpectedOwnedLen =
        FIELD_OFFSET(TEST_SYSTEM_HANDLE_INFO_EX, Handles) +
        (SIZE_T)OwnedEx->NumberOfHandles * sizeof(TEST_SYSTEM_HANDLE_ENTRY_EX);
    if(ExpectedOwnedLen != RetLenEx || DebugObjectTypeIndex == 0xFFFF || OwnedCountEx == 0)
    {
        printf("SystemExtendedHandleInformation owned DebugObject mismatch: ret=%u exp=%zu idx=%u cnt=%u\n",
               RetLenEx, ExpectedOwnedLen, DebugObjectTypeIndex, OwnedCountEx);
        Detected = true;
    }
    HeapFree(GetProcessHeap(), 0, OwnedEx);
    CloseHandle(TempDebugObj);

    if(DebugObjectTypeIndex == 0xFFFF)
        return Detected;

    // Cross-check SystemExtendedHandleInformation (64), SystemHandleInformation (16),
    // and ObjectTypesInformation: ReturnLength must match entry counts and
    // DebugObject handle counts must agree (WubbabooMark SkCheckHandles check).
    RetLenEx = 0;
    TEST_SYSTEM_HANDLE_INFO_EX* InfoEx =
        (TEST_SYSTEM_HANDLE_INFO_EX*)QueryHandleSnapshot(64, &RetLenEx);
    ULONG CountEx = 0;
    if(InfoEx != nullptr)
    {
        const SIZE_T ExpectedLen =
            FIELD_OFFSET(TEST_SYSTEM_HANDLE_INFO_EX, Handles) +
            (SIZE_T)InfoEx->NumberOfHandles * sizeof(TEST_SYSTEM_HANDLE_ENTRY_EX);
        if(ExpectedLen != RetLenEx)
        {
            printf("SystemExtendedHandleInformation ReturnLength mismatch: ret=%u exp=%zu\n",
                   RetLenEx, ExpectedLen);
            Detected = true;
        }
        for(ULONG_PTR i = 0; i < InfoEx->NumberOfHandles; i++)
        {
            if(InfoEx->Handles[i].ObjectTypeIndex == DebugObjectTypeIndex)
                CountEx++;
        }
        HeapFree(GetProcessHeap(), 0, InfoEx);
    }
    else
    {
        printf("SystemExtendedHandleInformation query failed\n");
        Detected = true;
    }

    ULONG RetLen16 = 0;
    TEST_SYSTEM_HANDLE_INFO* Info16 =
        (TEST_SYSTEM_HANDLE_INFO*)QueryHandleSnapshot(16, &RetLen16);
    ULONG Count16 = 0;
    if(Info16 != nullptr)
    {
        const SIZE_T ExpectedLen =
            FIELD_OFFSET(TEST_SYSTEM_HANDLE_INFO, Handles) +
            (SIZE_T)Info16->NumberOfHandles * sizeof(TEST_SYSTEM_HANDLE_ENTRY);
        if(ExpectedLen != RetLen16)
        {
            printf("SystemHandleInformation ReturnLength mismatch: ret=%u exp=%zu\n",
                   RetLen16, ExpectedLen);
            Detected = true;
        }
        for(ULONG i = 0; i < Info16->NumberOfHandles; i++)
        {
            if(Info16->Handles[i].ObjectTypeIndex == (UCHAR)DebugObjectTypeIndex)
                Count16++;
        }
        HeapFree(GetProcessHeap(), 0, Info16);
    }
    else
    {
        printf("SystemHandleInformation query failed\n");
        Detected = true;
    }

    ULONG TypesSize = 0;
    Status = NtQO(nullptr, ObjectTypesInformation, &TypesSize, sizeof(TypesSize), &TypesSize);
    if(Status == (NTSTATUS)0xC0000004L && TypesSize != 0)
    {
        const ULONG AllocSize = TypesSize + 0x10000;
        OBJECT_ALL_INFORMATION* All =
            (OBJECT_ALL_INFORMATION*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, AllocSize);
        if(All != nullptr)
        {
            ULONG ActualTypesSize = 0;
            if(NT_SUCCESS(NtQO(nullptr, ObjectTypesInformation, All, AllocSize, &ActualTypesSize)))
            {
                unsigned char* Location = (unsigned char*)All->ObjectTypeInformation;
                const wchar_t DebugObjName[] = L"DebugObject";
                const USHORT DebugObjLen = sizeof(DebugObjName) - sizeof(wchar_t);
                for(ULONG i = 0; i < All->NumberOfObjects; i++)
                {
                    OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Location;
                    if(Type->TypeName.Length == DebugObjLen &&
                            memcmp(Type->TypeName.Buffer, DebugObjName, DebugObjLen) == 0)
                    {
                        if(Type->TotalNumberOfHandles != CountEx ||
                                Type->TotalNumberOfHandles != Count16)
                        {
                            printf("DebugObject handle count mismatch: ObjectTypes=%u HandleEx=%u Handle16=%u\n",
                                   Type->TotalNumberOfHandles, CountEx, Count16);
                            Detected = true;
                        }
                        break;
                    }
                    Location = (unsigned char*)Type->TypeName.Buffer + Type->TypeName.MaximumLength;
                    Location = (unsigned char*)(((ULONG_PTR)Location + sizeof(void*) - 1) &
                                                -(LONG_PTR)sizeof(void*));
                }
            }
            HeapFree(GetProcessHeap(), 0, All);
        }
    }

    // Verify low-integrity caller restrictions on SystemHandleInformation (16)
    // and SystemExtendedHandleInformation (64) are preserved (never bypassed
    // by a kernel-mode ZwQuerySystemInformation fast-path).
    HANDLE ProcessToken = nullptr;
    if(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &ProcessToken))
    {
        HANDLE LowToken = nullptr;
        if(DuplicateTokenEx(ProcessToken,
                            TOKEN_ALL_ACCESS,
                            nullptr,
                            SecurityImpersonation,
                            TokenImpersonation,
                            &LowToken))
        {
            SID_IDENTIFIER_AUTHORITY MandatoryAuthority = { 0, 0, 0, 0, 0, 16 };
            PSID LowSid = nullptr;
            if(AllocateAndInitializeSid(&MandatoryAuthority,
                                        1,
                                        SECURITY_MANDATORY_LOW_RID,
                                        0, 0, 0, 0, 0, 0, 0,
                                        &LowSid))
            {
                TOKEN_MANDATORY_LABEL Label = {};
                Label.Label.Attributes = SE_GROUP_INTEGRITY;
                Label.Label.Sid = LowSid;
                if(SetTokenInformation(LowToken,
                                       TokenIntegrityLevel,
                                       &Label,
                                       sizeof(Label) + GetLengthSid(LowSid)) &&
                        ImpersonateLoggedOnUser(LowToken))
                {
                    const NTSTATUS StatusAccessDenied = (NTSTATUS)0xC0000022L;
                    const ULONG ProbeBufSize = 256 * 1024;
                    PVOID ProbeBuf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, ProbeBufSize);
                    if(ProbeBuf != nullptr)
                    {
                        ULONG RetLen = 0;
                        const NTSTATUS Small16 = NtQSI(16, ProbeBuf, sizeof(TEST_SYSTEM_HANDLE_INFO), nullptr);
                        if(Small16 == StatusAccessDenied)
                        {
                            const NTSTATUS Full16 = NtQSI(16, ProbeBuf, ProbeBufSize, &RetLen);
                            if(Full16 != StatusAccessDenied)
                            {
                                printf("Low-IL SystemHandleInformation restriction bypassed: %08X\n", Full16);
                                Detected = true;
                            }
                        }

                        const NTSTATUS Small64 = NtQSI(64, ProbeBuf, sizeof(TEST_SYSTEM_HANDLE_INFO_EX), nullptr);
                        if(Small64 == StatusAccessDenied)
                        {
                            const NTSTATUS Full64 = NtQSI(64, ProbeBuf, ProbeBufSize, &RetLen);
                            if(Full64 != StatusAccessDenied)
                            {
                                printf("Low-IL SystemExtendedHandleInformation restriction bypassed: %08X\n", Full64);
                                Detected = true;
                            }
                        }
                        HeapFree(GetProcessHeap(), 0, ProbeBuf);
                    }
                    RevertToSelf();
                }
                FreeSid(LowSid);
            }
            CloseHandle(LowToken);
        }
        CloseHandle(ProcessToken);
    }

    return Detected;
}

bool CheckSystemKernelDebuggerContracts()
{
    typedef NTSTATUS(NTAPI * pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQuerySystemInformation");
    if(NtQSI == nullptr)
        return false;

    const NTSTATUS StatusInvalidInfoClass = (NTSTATUS)0xC0000003L;
    bool Detected = false;
    ULONG RetLen = 0;

    // SystemKernelDebuggerInformation (35)
    struct
    {
        BOOLEAN DebuggerEnabled;
        BOOLEAN DebuggerNotPresent;
    } Info35 = {};
    NTSTATUS Status = NtQSI(35, &Info35, sizeof(Info35), &RetLen);
    if(NT_SUCCESS(Status) && (Info35.DebuggerEnabled || !Info35.DebuggerNotPresent))
    {
        printf("SystemKernelDebuggerInformation detected: enabled=%u notPresent=%u\n",
               Info35.DebuggerEnabled, Info35.DebuggerNotPresent);
        Detected = true;
    }

    // SystemKernelDebuggerInformationEx (149, Win8.1+)
    struct
    {
        BOOLEAN DebuggerAllowed;
        BOOLEAN DebuggerEnabled;
        BOOLEAN DebuggerPresent;
    } Info149 = {};
    Status = NtQSI(149, &Info149, sizeof(Info149), &RetLen);
    if(NT_SUCCESS(Status) && (Info149.DebuggerAllowed || Info149.DebuggerEnabled || Info149.DebuggerPresent))
    {
        printf("SystemKernelDebuggerInformationEx detected: allowed=%u enabled=%u present=%u\n",
               Info149.DebuggerAllowed, Info149.DebuggerEnabled, Info149.DebuggerPresent);
        Detected = true;
    }

    // SystemKernelDebuggerFlags (163, Win10+)
    UCHAR Flags163 = 0;
    Status = NtQSI(163, &Flags163, sizeof(Flags163), &RetLen);
    if(Status != StatusInvalidInfoClass && NT_SUCCESS(Status) && Flags163 != 0)
    {
        printf("SystemKernelDebuggerFlags detected: flags=0x%02X\n", Flags163);
        Detected = true;
    }

    // SystemKernelDebuggingAllowed (186, Win10+, Length=0)
    Status = NtQSI(186, nullptr, 0, &RetLen);
    if(Status != StatusInvalidInfoClass && NT_SUCCESS(Status))
    {
        printf("SystemKernelDebuggingAllowed detected: status=%08X\n", Status);
        Detected = true;
    }

    return Detected;
}

bool CheckObjectTypeInformation()
{
    typedef NTSTATUS(NTAPI * pNtCreateDebugObject)(PHANDLE, ULONG, PTEST_OBJECT_ATTRIBUTES, ULONG);
    typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

    pNtCreateDebugObject NtCDO = (pNtCreateDebugObject)GetProcAddress(
                                      GetModuleHandle(TEXT("ntdll.dll")),
                                      "NtCreateDebugObject");
    pNtQueryObject NtQO = (pNtQueryObject)GetProcAddress(
                              GetModuleHandle(TEXT("ntdll.dll")),
                              "NtQueryObject");
    if(NtCDO == NULL || NtQO == NULL)
        return false;

    TEST_OBJECT_ATTRIBUTES ObjectAttributes = { sizeof(TEST_OBJECT_ATTRIBUTES) };
    HANDLE DebugObjectHandle = NULL;
    NTSTATUS Status = NtCDO(&DebugObjectHandle, 0x0008, &ObjectAttributes, 0);
    if(!NT_SUCCESS(Status))
        return false;

    // Preserve every handle owned by the protected process, not merely one.
    // The active debugger may independently hold multiple handles to its own
    // debug object, all of which should be removed from the reported total.
    HANDLE DuplicateHandles[2] = {};
    ULONG OwnedHandleCount = 1;
    for(HANDLE& DuplicatedHandle : DuplicateHandles)
    {
        if(DuplicateHandle(
                    GetCurrentProcess(),
                    DebugObjectHandle,
                    GetCurrentProcess(),
                    &DuplicatedHandle,
                    0,
                    FALSE,
                    DUPLICATE_SAME_ACCESS))
        {
            OwnedHandleCount++;
        }
    }

    bool Detected = false;
    ULONG RequiredLength = 0;
    Status = NtQO(DebugObjectHandle, ObjectTypeInformation, NULL, 0, &RequiredLength);
    if(Status != (NTSTATUS)0xC0000004L || RequiredLength < sizeof(OBJECT_TYPE_INFORMATION)) // STATUS_INFO_LENGTH_MISMATCH
    {
        Detected = true;
    }
    else
    {
        OBJECT_TYPE_INFORMATION* TypeInformation = (OBJECT_TYPE_INFORMATION*)HeapAlloc(
                    GetProcessHeap(), HEAP_ZERO_MEMORY, RequiredLength);
        if(TypeInformation == NULL)
        {
            Detected = true;
        }
        else
        {
            Status = NtQO(DebugObjectHandle, ObjectTypeInformation, TypeInformation, RequiredLength, NULL);
            if(!NT_SUCCESS(Status) ||
                    TypeInformation->TotalNumberOfObjects == 0 ||
                    TypeInformation->TotalNumberOfHandles < OwnedHandleCount)
            {
                Detected = true;
            }

            // VMProtect 3.9.5+ overlaps ReturnLength with TypeName.Buffer.
            Status = NtQO(DebugObjectHandle,
                          ObjectTypeInformation,
                          TypeInformation,
                          RequiredLength,
                          (PULONG)&TypeInformation->TypeName.Buffer);
            if(!NT_SUCCESS(Status) ||
                    *(PULONG)&TypeInformation->TypeName.Buffer != RequiredLength ||
                    TypeInformation->TotalNumberOfObjects == 0 ||
                    TypeInformation->TotalNumberOfHandles < OwnedHandleCount)
            {
                Detected = true;
            }

            HeapFree(GetProcessHeap(), 0, TypeInformation);
        }
    }

    for(HANDLE DuplicatedHandle : DuplicateHandles)
    {
        if(DuplicatedHandle != NULL)
            CloseHandle(DuplicatedHandle);
    }
    CloseHandle(DebugObjectHandle);
    return Detected;
}

// ObjectListCheck uses NtQueryObject to check the environments
// list of objects and more specifically for the number of
// debug objects. This function can cause an exception (although rarely)
// so either surround it in a try catch or __try __except block
// but that shouldn't happen unless one tinkers with the function
bool CheckObjectList()
{
    __try
    {
        typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);

        POBJECT_ALL_INFORMATION pObjectAllInfo = NULL;
        void* pMemory = NULL;
        NTSTATUS Status;
        ULONG Size = 0;

        // Get NtQueryObject
        pNtQueryObject NtQO = (pNtQueryObject)GetProcAddress(
                                  GetModuleHandle(TEXT("ntdll.dll")),
                                  "NtQueryObject");

        // Get the size of the list
        Status = NtQO(NULL, ObjectTypesInformation, //ObjectAllTypesInformation
                      &Size, sizeof(ULONG), &Size);

        // Allocate room for the list
        pMemory = VirtualAlloc(NULL, SIZE_T(Size), MEM_RESERVE | MEM_COMMIT,
                               PAGE_READWRITE);

        if(pMemory == NULL)
            return false;

        // Now we can actually retrieve the list
        Status = NtQO(GetCurrentProcess(), ObjectTypesInformation, pMemory, Size, NULL);

        // Status != STATUS_SUCCESS
        if(Status != STATUS_SUCCESS)
        {
            VirtualFree(pMemory, 0, MEM_RELEASE);
            return false;
        }

        // We have the information we need
        pObjectAllInfo = (POBJECT_ALL_INFORMATION)pMemory;

        unsigned char* pObjInfoLocation = (unsigned char*)pObjectAllInfo->ObjectTypeInformation;

        ULONG NumObjects = pObjectAllInfo->NumberOfObjects;

        for(UINT i = 0; i < NumObjects; i++)
        {
            POBJECT_TYPE_INFORMATION pObjectTypeInfo = (POBJECT_TYPE_INFORMATION)pObjInfoLocation;

            // The debug object will always be present
            wchar_t DebugObject[] = L"DebugObject";
            auto DebugObjectLength = wcslen(DebugObject) * sizeof(wchar_t);
            if(pObjectTypeInfo->TypeName.Length == DebugObjectLength && !memcmp(pObjectTypeInfo->TypeName.Buffer, DebugObject, DebugObjectLength))  //UNICODE_STRING is not NULL-terminated (pointed to by deepzero!)
            {
                // Are there any objects?
                if(pObjectTypeInfo->TotalNumberOfObjects || pObjectTypeInfo->TotalNumberOfHandles)
                {
                    VirtualFree(pMemory, 0, MEM_RELEASE);
                    return true;
                }
                else
                {
                    VirtualFree(pMemory, 0, MEM_RELEASE);
                    return false;
                }
            }

            // Get the address of the current entries
            // string so we can find the end
            pObjInfoLocation = (unsigned char*)pObjectTypeInfo->TypeName.Buffer;

            // Add the size
            pObjInfoLocation += pObjectTypeInfo->TypeName.MaximumLength;

            // Skip the trailing null and alignment bytes
            ULONG_PTR tmp = ((ULONG_PTR)pObjInfoLocation) & -(int)sizeof(void*);

            // Not pretty but it works
            if((ULONG_PTR)tmp != (ULONG_PTR)pObjInfoLocation)
                tmp += sizeof(void*);
            pObjInfoLocation = ((unsigned char*)tmp);

        }

        VirtualFree(pMemory, 0, MEM_RELEASE);
        return false;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        puts("exception!");
        return false;
    }
}

bool CheckObjectTypesInformationOverlapContract()
{
    typedef NTSTATUS(NTAPI * pNtQueryObject)(
        HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    pNtQueryObject NtQO = (pNtQueryObject)GetProcAddress(
                              GetModuleHandle(TEXT("ntdll.dll")),
                              "NtQueryObject");
    if(NtQO == nullptr)
        return false;

    ULONG Size = 0;
    NTSTATUS Status = NtQO(nullptr, ObjectTypesInformation, &Size, sizeof(Size), &Size);
    if(Status != (NTSTATUS)0xC0000004L || Size == 0)
        return false;

    const ULONG BufferSize = Size + 0x10000;
    unsigned char* Buffer = (unsigned char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, BufferSize);
    if(Buffer == nullptr)
        return false;

    ULONG ActualLength = 0;
    Status = NtQO(nullptr, ObjectTypesInformation, Buffer, BufferSize, &ActualLength);
    if(!NT_SUCCESS(Status))
    {
        printf("ObjectTypesInformation baseline query failed: %08X\n", Status);
        HeapFree(GetProcessHeap(), 0, Buffer);
        return true;
    }

    OBJECT_ALL_INFORMATION* All = (OBJECT_ALL_INFORMATION*)Buffer;
    unsigned char* Location = (unsigned char*)All->ObjectTypeInformation;
    SIZE_T DebugObjectOffset = (SIZE_T)-1;
    SIZE_T PreviousObjectOffset = (SIZE_T)-1;
    SIZE_T PreviousOffset = (SIZE_T)-1;
    const wchar_t DebugObject[] = L"DebugObject";
    const USHORT DebugObjectLength = sizeof(DebugObject) - sizeof(wchar_t);
    for(ULONG i = 0; i < All->NumberOfObjects; i++)
    {
        OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Location;
        if(Type->TypeName.Length == DebugObjectLength &&
                memcmp(Type->TypeName.Buffer, DebugObject, DebugObjectLength) == 0)
        {
            DebugObjectOffset = (SIZE_T)(Location - Buffer);
            PreviousObjectOffset = PreviousOffset;
            break;
        }
        PreviousOffset = (SIZE_T)(Location - Buffer);
        Location = (unsigned char*)Type->TypeName.Buffer + Type->TypeName.MaximumLength;
        Location = (unsigned char*)(((ULONG_PTR)Location + sizeof(void*) - 1) &
                                    -(LONG_PTR)sizeof(void*));
    }

    bool Detected = DebugObjectOffset == (SIZE_T)-1 ||
                    PreviousObjectOffset == (SIZE_T)-1;
    if(Detected)
        puts("ObjectTypesInformation did not contain a preceding DebugObject entry");
    if(!Detected)
    {
        const SIZE_T OverlapOffsets[] =
        {
            DebugObjectOffset + FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TypeName.Buffer),
            PreviousObjectOffset + FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TypeName.MaximumLength),
            DebugObjectOffset + sizeof(OBJECT_TYPE_INFORMATION),
            DebugObjectOffset + FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TypeIndex)
        };
        for(ULONG i = 0; i < ARRAYSIZE(OverlapOffsets); i++)
        {
            ULONG NewActualLength = 0;
            Status = NtQO(nullptr,
                          ObjectTypesInformation,
                          Buffer,
                          BufferSize,
                          &NewActualLength);
            if(!NT_SUCCESS(Status))
            {
                printf("ObjectTypesInformation overlap reset failed: %08X\n", Status);
                Detected = true;
                break;
            }

            PULONG Overlap = (PULONG)(Buffer + OverlapOffsets[i]);
            Status = NtQO(nullptr, ObjectTypesInformation, Buffer, BufferSize, Overlap);
            if(!NT_SUCCESS(Status) || *Overlap != NewActualLength)
            {
                printf("ObjectTypesInformation overlap %u mismatch: %08X\n", i, Status);
                Detected = true;
            }
        }
    }

    // Bytes after the native object-type list are caller-owned even when the
    // supplied allocation is larger than ReturnLength. A filter must not scan
    // or modify a crafted entry in that tail.
    ULONG TailActualLength = 0;
    Status = NtQO(nullptr,
                  ObjectTypesInformation,
                  Buffer,
                  BufferSize,
                  &TailActualLength);
    if(NT_SUCCESS(Status))
    {
        All = (OBJECT_ALL_INFORMATION*)Buffer;
        Location = (unsigned char*)All->ObjectTypeInformation;
        for(ULONG i = 0; i < All->NumberOfObjects; i++)
        {
            OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Location;
            Location = (unsigned char*)Type->TypeName.Buffer +
                       Type->TypeName.MaximumLength;
            Location = (unsigned char*)(((ULONG_PTR)Location + sizeof(void*) - 1) &
                                        -(LONG_PTR)sizeof(void*));
        }

        const SIZE_T FakeSize = sizeof(OBJECT_TYPE_INFORMATION) + sizeof(DebugObject);
        if(Location >= Buffer + TailActualLength &&
                Location + FakeSize <= Buffer + BufferSize)
        {
            OBJECT_TYPE_INFORMATION* Fake =
                (OBJECT_TYPE_INFORMATION*)Location;
            memset(Fake, 0, FakeSize);
            Fake->TypeName.Buffer = (PWSTR)(Fake + 1);
            Fake->TypeName.Length = DebugObjectLength;
            Fake->TypeName.MaximumLength = sizeof(DebugObject);
            Fake->TotalNumberOfObjects = 0xA1B2C3D4;
            Fake->TotalNumberOfHandles = 0xB1C2D3E4;
            memcpy(Fake->TypeName.Buffer, DebugObject, sizeof(DebugObject));

            unsigned char Expected[sizeof(OBJECT_TYPE_INFORMATION) + sizeof(DebugObject)];
            memcpy(Expected, Fake, sizeof(Expected));
            Status = NtQO(nullptr,
                          ObjectTypesInformation,
                          Buffer,
                          BufferSize,
                          &TailActualLength);
            if(!NT_SUCCESS(Status) ||
                    memcmp(Fake, Expected, sizeof(Expected)) != 0)
            {
                printf("ObjectTypesInformation tail contract mismatch: %08X\n", Status);
                Detected = true;
            }
        }
    }
    else
    {
        printf("ObjectTypesInformation tail setup failed: %08X\n", Status);
        Detected = true;
    }

    HeapFree(GetProcessHeap(), 0, Buffer);
    return Detected;
}

enum PROCESSINFOCLASS
{
    ProcessBasicInformation = 0, // 0, q: PROCESS_BASIC_INFORMATION, PROCESS_EXTENDED_BASIC_INFORMATION
    ProcessQuotaLimits, // qs: QUOTA_LIMITS, QUOTA_LIMITS_EX
    ProcessIoCounters, // q: IO_COUNTERS
    ProcessVmCounters, // q: VM_COUNTERS, VM_COUNTERS_EX
    ProcessTimes, // q: KERNEL_USER_TIMES
    ProcessBasePriority, // s: KPRIORITY
    ProcessRaisePriority, // s: ULONG
    ProcessDebugPort, // q: HANDLE
    ProcessExceptionPort, // s: HANDLE
    ProcessAccessToken, // s: PROCESS_ACCESS_TOKEN
    ProcessLdtInformation, // 10
    ProcessLdtSize,
    ProcessDefaultHardErrorMode, // qs: ULONG
    ProcessIoPortHandlers, // (kernel-mode only)
    ProcessPooledUsageAndLimits, // q: POOLED_USAGE_AND_LIMITS
    ProcessWorkingSetWatch, // q: PROCESS_WS_WATCH_INFORMATION[]; s: void
    ProcessUserModeIOPL,
    ProcessEnableAlignmentFaultFixup, // s: BOOLEAN
    ProcessPriorityClass, // qs: PROCESS_PRIORITY_CLASS
    ProcessWx86Information,
    ProcessHandleCount, // 20, q: ULONG, PROCESS_HANDLE_INFORMATION
    ProcessAffinityMask, // s: KAFFINITY
    ProcessPriorityBoost, // qs: ULONG
    ProcessDeviceMap, // qs: PROCESS_DEVICEMAP_INFORMATION, PROCESS_DEVICEMAP_INFORMATION_EX
    ProcessSessionInformation, // q: PROCESS_SESSION_INFORMATION
    ProcessForegroundInformation, // s: PROCESS_FOREGROUND_BACKGROUND
    ProcessWow64Information, // q: ULONG_PTR
    ProcessImageFileName, // q: UNICODE_STRING
    ProcessLUIDDeviceMapsEnabled, // q: ULONG
    ProcessBreakOnTermination, // qs: ULONG
    ProcessDebugObjectHandle, // 30, q: HANDLE
    ProcessDebugFlags, // qs: ULONG
    ProcessHandleTracing, // q: PROCESS_HANDLE_TRACING_QUERY; s: size 0 disables, otherwise enables
    ProcessIoPriority, // qs: ULONG
    ProcessExecuteFlags, // qs: ULONG
    ProcessResourceManagement,
    ProcessCookie, // q: ULONG
    ProcessImageInformation, // q: SECTION_IMAGE_INFORMATION
    ProcessCycleTime, // q: PROCESS_CYCLE_TIME_INFORMATION
    ProcessPagePriority, // q: ULONG
    ProcessInstrumentationCallback, // 40
    ProcessThreadStackAllocation, // s: PROCESS_STACK_ALLOCATION_INFORMATION, PROCESS_STACK_ALLOCATION_INFORMATION_EX
    ProcessWorkingSetWatchEx, // q: PROCESS_WS_WATCH_INFORMATION_EX[]
    ProcessImageFileNameWin32, // q: UNICODE_STRING
    ProcessImageFileMapping, // q: HANDLE (input)
    ProcessAffinityUpdateMode, // qs: PROCESS_AFFINITY_UPDATE_MODE
    ProcessMemoryAllocationMode, // qs: PROCESS_MEMORY_ALLOCATION_MODE
    ProcessGroupInformation, // q: USHORT[]
    ProcessTokenVirtualizationEnabled, // s: ULONG
    ProcessConsoleHostProcess, // q: ULONG_PTR
    ProcessWindowInformation, // 50, q: PROCESS_WINDOW_INFORMATION
    ProcessHandleInformation, // q: PROCESS_HANDLE_SNAPSHOT_INFORMATION // since WIN8
    ProcessMitigationPolicy, // s: PROCESS_MITIGATION_POLICY_INFORMATION
    ProcessDynamicFunctionTableInformation,
    ProcessHandleCheckingMode,
    ProcessKeepAliveCount, // q: PROCESS_KEEPALIVE_COUNT_INFORMATION
    ProcessRevokeFileHandles, // s: PROCESS_REVOKE_FILE_HANDLES_INFORMATION
    MaxProcessInfoClass
};

bool NTAPI NtSetInformationProcess(
    IN HANDLE ProcessHandle,
    IN PROCESSINFOCLASS ProcessInformationClass,
    IN PVOID ProcessInformation,
    IN ULONG ProcessInformationLength
)
{
    typedef NTSTATUS(NTAPI * NTSETINFORMATIONPROCESS)
    (
        IN HANDLE ProcessHandle,
        IN PROCESSINFOCLASS ProcessInformationClass,
        IN PVOID ProcessInformation,
        IN ULONG ProcessInformationLength
    );
    static NTSETINFORMATIONPROCESS NtSIP = 0;
    if(!NtSIP)
    {
        NtSIP = (NTSETINFORMATIONPROCESS)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtSetInformationProcess");
        if(!NtSIP)
            return false;
    }
    return NT_SUCCESS(NtSIP(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength));
}

bool CheckSystemDebugger()
{
    typedef struct _SYSTEM_KERNEL_DEBUGGER_INFORMATION
    {
        BOOLEAN DebuggerEnabled;
        BOOLEAN DebuggerNotPresent;
    } SYSTEM_KERNEL_DEBUGGER_INFORMATION, *PSYSTEM_KERNEL_DEBUGGER_INFORMATION;
    enum SYSTEM_INFORMATION_CLASS { SystemKernelDebuggerInformation = 35 };
    typedef NTSTATUS(__stdcall * ZW_QUERY_SYSTEM_INFORMATION)(IN SYSTEM_INFORMATION_CLASS SystemInformationClass, IN OUT PVOID SystemInformation, IN ULONG SystemInformationLength, OUT PULONG ReturnLength);
    ZW_QUERY_SYSTEM_INFORMATION ZwQuerySystemInformation;
    SYSTEM_KERNEL_DEBUGGER_INFORMATION Info;
    ZwQuerySystemInformation = (ZW_QUERY_SYSTEM_INFORMATION)GetProcAddress(GetModuleHandleA("ntdll.dll"), "ZwQuerySystemInformation");
    if(ZwQuerySystemInformation && NT_SUCCESS(ZwQuerySystemInformation(SystemKernelDebuggerInformation, &Info, sizeof(Info), NULL)))
    {
        if(Info.DebuggerEnabled || !Info.DebuggerNotPresent)
        {
            return true;
        }
    }
    return false;
}

bool CheckSystemDebugControl()
{
    enum SYSDBG_COMMAND { SysDbgQueryModuleInformation = 0 };
    typedef NTSTATUS(__stdcall * ZW_SYSTEM_DEBUG_CONTROL)(IN SYSDBG_COMMAND Command, IN PVOID InputBuffer OPTIONAL, IN ULONG InputBufferLength, OUT PVOID OutputBuffer OPTIONAL, IN ULONG OutputBufferLength, OUT PULONG ReturnLength OPTIONAL);
    static const NTSTATUS STATUS_DEBUGGER_INACTIVE = (NTSTATUS)0xC0000354L;
    ZW_SYSTEM_DEBUG_CONTROL ZwSystemDebugControl = (ZW_SYSTEM_DEBUG_CONTROL)GetProcAddress(GetModuleHandleA("ntdll.dll"), "ZwSystemDebugControl");
    if(ZwSystemDebugControl == NULL)
    {
        return false;
    }
    return ZwSystemDebugControl(SysDbgQueryModuleInformation, NULL, 0, NULL, 0, NULL) != STATUS_DEBUGGER_INACTIVE;
}

bool CheckNtClose()
{
    __try
    {
        CloseHandle((HANDLE)0x1234);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return true;
    }
    return false;
}

struct TOCTOU_WATCH_CONTEXT
{
    volatile LONG Running;
    volatile LONG Detected;
    volatile LONG Ready;
    PVOID Buffer;
    SIZE_T Offset1;
    SIZE_T Offset2;
    ULONG MaxAllowed1;
    ULONG MaxAllowed2;
    ULONG MaxEntries;
    USHORT DebugObjectTypeIndex;
    ULONG SelfPid;
};

static DWORD WINAPI WatchTypeInfoToctouProc(PVOID Parameter)
{
    TOCTOU_WATCH_CONTEXT* Ctx = (TOCTOU_WATCH_CONTEXT*)Parameter;
    InterlockedExchange(&Ctx->Ready, 1);
    while(InterlockedCompareExchange(&Ctx->Running, 1, 1) != 0)
    {
        const ULONG Val1 = *(volatile ULONG*)((unsigned char*)Ctx->Buffer + Ctx->Offset1);
        const ULONG Val2 = *(volatile ULONG*)((unsigned char*)Ctx->Buffer + Ctx->Offset2);
        if(Val1 > Ctx->MaxAllowed1 || Val2 > Ctx->MaxAllowed2)
            InterlockedIncrement(&Ctx->Detected);
    }
    return 0;
}

static DWORD WINAPI WatchHandleExToctouProc(PVOID Parameter)
{
    struct WATCH_HANDLE_ENTRY_EX
    {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct WATCH_HANDLE_INFO_EX
    {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        WATCH_HANDLE_ENTRY_EX Handles[1];
    };

    TOCTOU_WATCH_CONTEXT* Ctx = (TOCTOU_WATCH_CONTEXT*)Parameter;
    volatile WATCH_HANDLE_INFO_EX* Info = (volatile WATCH_HANDLE_INFO_EX*)Ctx->Buffer;
    InterlockedExchange(&Ctx->Ready, 1);
    while(InterlockedCompareExchange(&Ctx->Running, 1, 1) != 0)
    {
        ULONG_PTR Count = Info->NumberOfHandles;
        if(Count > Ctx->MaxEntries)
            Count = Ctx->MaxEntries;
        for(ULONG_PTR i = 0; i < Count; i++)
        {
            if(Info->Handles[i].ObjectTypeIndex == Ctx->DebugObjectTypeIndex)
            {
                InterlockedIncrement(&Ctx->Detected);
                break;
            }
        }
    }
    return 0;
}

static DWORD WINAPI WatchContextFlagsRaceProc(PVOID Parameter)
{
    TOCTOU_WATCH_CONTEXT* Ctx = (TOCTOU_WATCH_CONTEXT*)Parameter;
    volatile DWORD* FlagsPtr = (volatile DWORD*)((unsigned char*)Ctx->Buffer + Ctx->Offset1);
    InterlockedExchange(&Ctx->Ready, 1);
    while(InterlockedCompareExchange(&Ctx->Running, 1, 1) != 0)
    {
        if((*FlagsPtr & 0x10) == 0)
            InterlockedIncrement(&Ctx->Detected);
    }
    return 0;
}

bool CheckDebugObjectHighWaterContract()
{
    typedef NTSTATUS(NTAPI * pNtCreateDebugObject)(PHANDLE, ULONG, PTEST_OBJECT_ATTRIBUTES, ULONG);
    typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    pNtCreateDebugObject NtCDO = (pNtCreateDebugObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtCreateDebugObject");
    pNtQueryObject NtQO = (pNtQueryObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryObject");
    if(NtCDO == nullptr || NtQO == nullptr)
        return false;

    ULONG BaseHighObj = 0;
    ULONG BaseHighHnd = 0;
    ULONG TypesSize = 0;
    NTSTATUS Status = NtQO(nullptr, ObjectTypesInformation, &TypesSize, sizeof(TypesSize), &TypesSize);
    if(Status == (NTSTATUS)0xC0000004L && TypesSize != 0)
    {
        const ULONG AllocSize = TypesSize + 0x10000;
        OBJECT_ALL_INFORMATION* All =
            (OBJECT_ALL_INFORMATION*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, AllocSize);
        if(All != nullptr)
        {
            ULONG ActualLen = 0;
            if(NT_SUCCESS(NtQO(nullptr, ObjectTypesInformation, All, AllocSize, &ActualLen)))
            {
                unsigned char* Loc = (unsigned char*)All->ObjectTypeInformation;
                const wchar_t DebugObjName[] = L"DebugObject";
                const USHORT DebugObjLen = sizeof(DebugObjName) - sizeof(wchar_t);
                for(ULONG i = 0; i < All->NumberOfObjects; i++)
                {
                    OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Loc;
                    if(Type->TypeName.Length == DebugObjLen &&
                            memcmp(Type->TypeName.Buffer, DebugObjName, DebugObjLen) == 0)
                    {
                        BaseHighObj = Type->HighWaterNumberOfObjects;
                        BaseHighHnd = Type->HighWaterNumberOfHandles;
                        break;
                    }
                    Loc = (unsigned char*)Type->TypeName.Buffer + Type->TypeName.MaximumLength;
                    Loc = (unsigned char*)(((ULONG_PTR)Loc + sizeof(void*) - 1) &
                                           -(LONG_PTR)sizeof(void*));
                }
            }
            HeapFree(GetProcessHeap(), 0, All);
        }
    }

    // Create enough simultaneous DebugObjects and handles to exceed any prior
    // high-water mark so Total and HighWater must match on native Windows.
    const ULONG TargetObjects = BaseHighObj + 2;
    const ULONG TargetHandles = (BaseHighHnd + 2) > TargetObjects ? (BaseHighHnd + 2) : TargetObjects;
    if(TargetObjects > 64 || TargetHandles > 64)
        return false;

    HANDLE Objects[64] = {};
    HANDLE ExtraHandles[64] = {};
    ULONG CreatedObjects = 0;
    ULONG CreatedExtraHandles = 0;
    TEST_OBJECT_ATTRIBUTES ObjAttr = { sizeof(TEST_OBJECT_ATTRIBUTES) };
    for(ULONG i = 0; i < TargetObjects; i++)
    {
        if(!NT_SUCCESS(NtCDO(&Objects[i], 0x000F000F, &ObjAttr, 0)) || Objects[i] == nullptr)
            break;
        CreatedObjects++;
    }
    if(CreatedObjects > 0)
    {
        for(ULONG i = CreatedObjects; i < TargetHandles; i++)
        {
            if(!DuplicateHandle(GetCurrentProcess(), Objects[0],
                                GetCurrentProcess(), &ExtraHandles[CreatedExtraHandles],
                                0, FALSE, DUPLICATE_SAME_ACCESS))
            {
                break;
            }
            CreatedExtraHandles++;
        }
    }

    bool Detected = false;
    if(CreatedObjects == TargetObjects && CreatedObjects + CreatedExtraHandles == TargetHandles)
    {
        ULONG RequiredLength = 0;
        Status = NtQO(Objects[0], ObjectTypeInformation, nullptr, 0, &RequiredLength);
        if(Status == (NTSTATUS)0xC0000004L && RequiredLength >= sizeof(OBJECT_TYPE_INFORMATION))
        {
            OBJECT_TYPE_INFORMATION* Info =
                (OBJECT_TYPE_INFORMATION*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, RequiredLength);
            if(Info != nullptr)
            {
                if(NT_SUCCESS(NtQO(Objects[0], ObjectTypeInformation, Info, RequiredLength, nullptr)))
                {
                    if(Info->HighWaterNumberOfObjects != Info->TotalNumberOfObjects ||
                            Info->HighWaterNumberOfHandles != Info->TotalNumberOfHandles)
                    {
                        printf("DebugObject HighWater mismatch: Total=%u/%u HighWater=%u/%u\n",
                               Info->TotalNumberOfObjects, Info->TotalNumberOfHandles,
                               Info->HighWaterNumberOfObjects, Info->HighWaterNumberOfHandles);
                        Detected = true;
                    }
                }
                HeapFree(GetProcessHeap(), 0, Info);
            }
        }
    }

    for(ULONG i = 0; i < CreatedExtraHandles; i++)
        CloseHandle(ExtraHandles[i]);
    for(ULONG i = 0; i < CreatedObjects; i++)
        CloseHandle(Objects[i]);
    return Detected;
}

bool CheckQueryToctouContract()
{
    typedef NTSTATUS(NTAPI * pNtCreateDebugObject)(PHANDLE, ULONG, PTEST_OBJECT_ATTRIBUTES, ULONG);
    typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    typedef NTSTATUS(NTAPI * pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);

    pNtCreateDebugObject NtCDO = (pNtCreateDebugObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtCreateDebugObject");
    pNtQueryObject NtQO = (pNtQueryObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryObject");
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQuerySystemInformation");
    if(NtCDO == nullptr || NtQO == nullptr || NtQSI == nullptr)
        return false;

    bool Detected = false;
    TEST_OBJECT_ATTRIBUTES ObjAttr = { sizeof(TEST_OBJECT_ATTRIBUTES) };
    HANDLE TempDebugObj = nullptr;
    if(!NT_SUCCESS(NtCDO(&TempDebugObj, 0x000F000F, &ObjAttr, 0)) || TempDebugObj == nullptr)
        return false;

    // 1. NtQueryObject(ObjectTypeInformation) TOCTOU: unsanitized DebugObject
    //    totals must never appear transiently in user memory.
    ULONG RequiredLength = 0;
    NTSTATUS Status = NtQO(TempDebugObj, ObjectTypeInformation, nullptr, 0, &RequiredLength);
    if(Status == (NTSTATUS)0xC0000004L && RequiredLength >= sizeof(OBJECT_TYPE_INFORMATION))
    {
        OBJECT_TYPE_INFORMATION* TypeInfo =
            (OBJECT_TYPE_INFORMATION*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, RequiredLength);
        if(TypeInfo != nullptr)
        {
            TOCTOU_WATCH_CONTEXT Watch = {};
            Watch.Running = 1;
            Watch.Buffer = TypeInfo;
            Watch.Offset1 = FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TotalNumberOfObjects);
            Watch.Offset2 = FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TotalNumberOfHandles);
            Watch.MaxAllowed1 = 1;
            Watch.MaxAllowed2 = 1;

            HANDLE Watcher = CreateThread(nullptr, 0, WatchTypeInfoToctouProc, &Watch, 0, nullptr);
            if(Watcher != nullptr)
            {
                while(InterlockedCompareExchange(&Watch.Ready, 0, 0) == 0)
                    SwitchToThread();
                for(ULONG i = 0; i < 250 && InterlockedCompareExchange(&Watch.Detected, 0, 0) == 0; i++)
                {
                    ULONG RetLen = 0;
                    NtQO(TempDebugObj, ObjectTypeInformation, TypeInfo, RequiredLength, &RetLen);
                }
                InterlockedExchange(&Watch.Running, 0);
                WaitForSingleObject(Watcher, INFINITE);
                CloseHandle(Watcher);
                if(Watch.Detected != 0)
                {
                    printf("NtQueryObject(ObjectTypeInformation) TOCTOU detected (%ld hits)\n", Watch.Detected);
                    Detected = true;
                }
            }
            HeapFree(GetProcessHeap(), 0, TypeInfo);
        }
    }

    // Learn DebugObjectTypeIndex for SystemExtendedHandleInformation TOCTOU.
    struct WATCH_HANDLE_ENTRY_EX
    {
        PVOID Object;
        ULONG_PTR UniqueProcessId;
        ULONG_PTR HandleValue;
        ULONG GrantedAccess;
        USHORT CreatorBackTraceIndex;
        USHORT ObjectTypeIndex;
        ULONG HandleAttributes;
        ULONG Reserved;
    };
    struct WATCH_HANDLE_INFO_EX
    {
        ULONG_PTR NumberOfHandles;
        ULONG_PTR Reserved;
        WATCH_HANDLE_ENTRY_EX Handles[1];
    };

    USHORT DebugObjectTypeIndex = 0xFFFF;
    ULONG SnapSize = 256 * 1024;
    PVOID SnapBuf = nullptr;
    for(ULONG Attempt = 0; Attempt < 12; Attempt++)
    {
        SnapBuf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, SnapSize);
        if(SnapBuf == nullptr)
            break;
        ULONG RetLen = 0;
        Status = NtQSI(64, SnapBuf, SnapSize, &RetLen);
        if(Status == (NTSTATUS)0xC0000004L)
        {
            HeapFree(GetProcessHeap(), 0, SnapBuf);
            SnapBuf = nullptr;
            SnapSize = RetLen > SnapSize ? RetLen + (256 * 1024) : SnapSize * 2;
            if(SnapSize > 64 * 1024 * 1024)
                break;
            continue;
        }
        if(NT_SUCCESS(Status))
        {
            WATCH_HANDLE_INFO_EX* Info = (WATCH_HANDLE_INFO_EX*)SnapBuf;
            const ULONG_PTR SelfPid = (ULONG_PTR)GetCurrentProcessId();
            for(ULONG_PTR i = 0; i < Info->NumberOfHandles; i++)
            {
                if(Info->Handles[i].UniqueProcessId == SelfPid &&
                        Info->Handles[i].HandleValue == (ULONG_PTR)TempDebugObj)
                {
                    DebugObjectTypeIndex = Info->Handles[i].ObjectTypeIndex;
                    break;
                }
            }
        }
        break;
    }

    CloseHandle(TempDebugObj);

    // 2. NtQuerySystemInformation(SystemExtendedHandleInformation) TOCTOU:
    //    debugger's DebugObject handle must never appear transiently in SnapBuf.
    if(SnapBuf != nullptr && DebugObjectTypeIndex != 0xFFFF)
    {
        memset(SnapBuf, 0, SnapSize);
        const ULONG MaxEntries =
            (ULONG)((SnapSize - FIELD_OFFSET(WATCH_HANDLE_INFO_EX, Handles)) /
                    sizeof(WATCH_HANDLE_ENTRY_EX));
        TOCTOU_WATCH_CONTEXT Watch = {};
        Watch.Running = 1;
        Watch.Buffer = SnapBuf;
        Watch.MaxEntries = MaxEntries;
        Watch.DebugObjectTypeIndex = DebugObjectTypeIndex;
        Watch.SelfPid = GetCurrentProcessId();

        HANDLE Watcher = CreateThread(nullptr, 0, WatchHandleExToctouProc, &Watch, 0, nullptr);
        if(Watcher != nullptr)
        {
            while(InterlockedCompareExchange(&Watch.Ready, 0, 0) == 0)
                SwitchToThread();
            for(ULONG i = 0; i < 200 && InterlockedCompareExchange(&Watch.Detected, 0, 0) == 0; i++)
            {
                ((volatile WATCH_HANDLE_INFO_EX*)SnapBuf)->NumberOfHandles = 0;
                ULONG RetLen = 0;
                NtQSI(64, SnapBuf, SnapSize, &RetLen);
            }
            InterlockedExchange(&Watch.Running, 0);
            WaitForSingleObject(Watcher, INFINITE);
            CloseHandle(Watcher);
            if(Watch.Detected != 0)
            {
                printf("SystemExtendedHandleInformation TOCTOU detected (%ld hits)\n", Watch.Detected);
                Detected = true;
            }
        }
    }
    if(SnapBuf != nullptr)
        HeapFree(GetProcessHeap(), 0, SnapBuf);

    // 3. NtQueryObject(ObjectTypesInformation) TOCTOU: unsanitized DebugObject
    //    counts must never appear transiently in user memory.
    ULONG TypesSize = 0;
    Status = NtQO(nullptr, ObjectTypesInformation, &TypesSize, sizeof(TypesSize), &TypesSize);
    if(Status == (NTSTATUS)0xC0000004L && TypesSize != 0)
    {
        const ULONG AllocSize = TypesSize + 0x10000;
        OBJECT_ALL_INFORMATION* All =
            (OBJECT_ALL_INFORMATION*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, AllocSize);
        if(All != nullptr)
        {
            ULONG ActualLen = 0;
            SIZE_T DebugObjOffset = (SIZE_T)-1;
            if(NT_SUCCESS(NtQO(nullptr, ObjectTypesInformation, All, AllocSize, &ActualLen)))
            {
                unsigned char* Loc = (unsigned char*)All->ObjectTypeInformation;
                const wchar_t DebugObjName[] = L"DebugObject";
                const USHORT DebugObjLen = sizeof(DebugObjName) - sizeof(wchar_t);
                for(ULONG i = 0; i < All->NumberOfObjects; i++)
                {
                    OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Loc;
                    if(Type->TypeName.Length == DebugObjLen &&
                            memcmp(Type->TypeName.Buffer, DebugObjName, DebugObjLen) == 0)
                    {
                        DebugObjOffset = (SIZE_T)(Loc - (unsigned char*)All);
                        break;
                    }
                    Loc = (unsigned char*)Type->TypeName.Buffer + Type->TypeName.MaximumLength;
                    Loc = (unsigned char*)(((ULONG_PTR)Loc + sizeof(void*) - 1) &
                                           -(LONG_PTR)sizeof(void*));
                }
            }

            if(DebugObjOffset != (SIZE_T)-1)
            {
                TOCTOU_WATCH_CONTEXT Watch = {};
                Watch.Running = 1;
                Watch.Buffer = All;
                Watch.Offset1 = DebugObjOffset + FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TotalNumberOfObjects);
                Watch.Offset2 = DebugObjOffset + FIELD_OFFSET(OBJECT_TYPE_INFORMATION, TotalNumberOfHandles);
                Watch.MaxAllowed1 = 0;
                Watch.MaxAllowed2 = 0;

                HANDLE Watcher = CreateThread(nullptr, 0, WatchTypeInfoToctouProc, &Watch, 0, nullptr);
                if(Watcher != nullptr)
                {
                    while(InterlockedCompareExchange(&Watch.Ready, 0, 0) == 0)
                        SwitchToThread();
                    for(ULONG i = 0; i < 200 && InterlockedCompareExchange(&Watch.Detected, 0, 0) == 0; i++)
                    {
                        ULONG RetLen = 0;
                        NtQO(nullptr, ObjectTypesInformation, All, AllocSize, &RetLen);
                    }
                    InterlockedExchange(&Watch.Running, 0);
                    WaitForSingleObject(Watcher, INFINITE);
                    CloseHandle(Watcher);
                    if(Watch.Detected != 0)
                    {
                        printf("NtQueryObject(ObjectTypesInformation) TOCTOU detected (%ld hits)\n", Watch.Detected);
                        Detected = true;
                    }
                }
            }
            HeapFree(GetProcessHeap(), 0, All);
        }
    }

    return Detected;
}

bool CheckGetContextFlagsRaceContract()
{
    typedef NTSTATUS(NTAPI * NT_GET_CONTEXT_THREAD)(HANDLE, PCONTEXT);
    NT_GET_CONTEXT_THREAD NtGCT = (NT_GET_CONTEXT_THREAD)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtGetContextThread");
    if(NtGCT == nullptr)
        return false;

    __declspec(align(16)) CONTEXT Context;
    memset(&Context, 0, sizeof(Context));
    Context.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    TOCTOU_WATCH_CONTEXT Watch = {};
    Watch.Running = 1;
    Watch.Buffer = &Context;
    Watch.Offset1 = FIELD_OFFSET(CONTEXT, ContextFlags);

    HANDLE Watcher = CreateThread(nullptr, 0, WatchContextFlagsRaceProc, &Watch, 0, nullptr);
    if(Watcher == nullptr)
        return false;

    while(InterlockedCompareExchange(&Watch.Ready, 0, 0) == 0)
        SwitchToThread();

    for(ULONG i = 0; i < 20000 && InterlockedCompareExchange(&Watch.Detected, 0, 0) == 0; i++)
        NtGCT(GetCurrentThread(), &Context);

    InterlockedExchange(&Watch.Running, 0);
    WaitForSingleObject(Watcher, INFINITE);
    CloseHandle(Watcher);

    if(Watch.Detected != 0)
    {
        printf("NtGetContextThread in-place ContextFlags flip detected (%ld hits)\n", Watch.Detected);
        return true;
    }
    return false;
}

bool CheckPaddingPreservationContract()
{
    typedef NTSTATUS(NTAPI * pNtQueryObject)(HANDLE, OBJECT_INFORMATION_CLASS, PVOID, ULONG, PULONG);
    typedef NTSTATUS(NTAPI * pNtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
    pNtQueryObject NtQO = (pNtQueryObject)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQueryObject");
    pNtQuerySystemInformation NtQSI = (pNtQuerySystemInformation)
            GetProcAddress(GetModuleHandle(TEXT("ntdll.dll")), "NtQuerySystemInformation");
    if(NtQO == nullptr || NtQSI == nullptr)
        return false;

    bool Detected = false;
    const unsigned char Sentinel = 0xA5;

    // 1. NtQueryObject(ObjectTypesInformation) must preserve caller-initialized
    //    padding/alignment gaps (never leak uninitialized kernel pool bytes or
    //    clobber untouched gaps).
    ULONG TypesSize = 0;
    NTSTATUS Status = NtQO(nullptr, ObjectTypesInformation, &TypesSize, sizeof(TypesSize), &TypesSize);
    if(Status == (NTSTATUS)0xC0000004L && TypesSize != 0)
    {
        const ULONG AllocSize = TypesSize + 0x10000;
        unsigned char* Buffer = (unsigned char*)HeapAlloc(GetProcessHeap(), 0, AllocSize);
        if(Buffer != nullptr)
        {
            memset(Buffer, Sentinel, AllocSize);
            ULONG ActualLen = 0;
            if(NT_SUCCESS(NtQO(nullptr, ObjectTypesInformation, Buffer, AllocSize, &ActualLen)))
            {
                OBJECT_ALL_INFORMATION* All = (OBJECT_ALL_INFORMATION*)Buffer;
#ifdef _WIN64
                for(SIZE_T Off = sizeof(ULONG); Off < FIELD_OFFSET(OBJECT_ALL_INFORMATION, ObjectTypeInformation); Off++)
                {
                    if(Buffer[Off] != Sentinel)
                    {
                        printf("ObjectTypesInformation header padding clobbered at +%zu: 0x%02X\n", Off, Buffer[Off]);
                        Detected = true;
                        break;
                    }
                }
#endif
                unsigned char* Loc = (unsigned char*)All->ObjectTypeInformation;
                unsigned char* BufEnd = Buffer + (ActualLen <= AllocSize ? ActualLen : AllocSize);
                bool GapReported = false;
                for(ULONG i = 0; i < All->NumberOfObjects && !GapReported; i++)
                {
                    if(Loc + sizeof(OBJECT_TYPE_INFORMATION) > BufEnd)
                        break;
                    OBJECT_TYPE_INFORMATION* Type = (OBJECT_TYPE_INFORMATION*)Loc;
                    unsigned char* NameEnd = (unsigned char*)Type->TypeName.Buffer + Type->TypeName.MaximumLength;
                    ULONG_PTR NextAddr = ((ULONG_PTR)NameEnd + sizeof(void*) - 1) & -(LONG_PTR)sizeof(void*);
                    unsigned char* Next = (unsigned char*)NextAddr;
                    if(NameEnd < Loc || Next > BufEnd)
                        break;
                    for(unsigned char* p = NameEnd; p < Next; p++)
                    {
                        if(*p != Sentinel)
                        {
                            printf("ObjectTypesInformation alignment gap clobbered (entry %u, +%zu): 0x%02X\n",
                                   i, (SIZE_T)(p - Buffer), *p);
                            Detected = true;
                            GapReported = true;
                            break;
                        }
                    }
                    Loc = Next;
                }
            }
            HeapFree(GetProcessHeap(), 0, Buffer);
        }
    }

#ifdef _WIN64
    // 2. NtQuerySystemInformation(SystemHandleInformation) on x64 leaves the
    //    4-byte header padding [4..7] and each entry's trailing 4-byte padding
    //    [20..23] untouched.
    struct PAD_HANDLE_ENTRY
    {
        USHORT UniqueProcessId;
        USHORT CreatorBackTraceIndex;
        UCHAR ObjectTypeIndex;
        UCHAR HandleAttributes;
        USHORT HandleValue;
        PVOID Object;
        ULONG GrantedAccess;
        UCHAR TrailingPad[4];
    };
    struct PAD_HANDLE_INFO
    {
        ULONG NumberOfHandles;
        UCHAR HeaderPad[4];
        PAD_HANDLE_ENTRY Handles[1];
    };

    ULONG SnapSize = 256 * 1024;
    for(ULONG Attempt = 0; Attempt < 12; Attempt++)
    {
        unsigned char* Snap = (unsigned char*)HeapAlloc(GetProcessHeap(), 0, SnapSize);
        if(Snap == nullptr)
            break;
        memset(Snap, Sentinel, SnapSize);
        ULONG RetLen = 0;
        Status = NtQSI(16, Snap, SnapSize, &RetLen);
        if(Status == (NTSTATUS)0xC0000004L)
        {
            HeapFree(GetProcessHeap(), 0, Snap);
            SnapSize = RetLen > SnapSize ? RetLen + (256 * 1024) : SnapSize * 2;
            if(SnapSize > 64 * 1024 * 1024)
                break;
            continue;
        }
        if(NT_SUCCESS(Status))
        {
            PAD_HANDLE_INFO* Info = (PAD_HANDLE_INFO*)Snap;
            for(SIZE_T j = 0; j < sizeof(Info->HeaderPad); j++)
            {
                if(Info->HeaderPad[j] != Sentinel)
                {
                    printf("SystemHandleInformation header padding clobbered at +%zu: 0x%02X\n",
                           sizeof(ULONG) + j, Info->HeaderPad[j]);
                    Detected = true;
                    break;
                }
            }
            const ULONG CheckCount = Info->NumberOfHandles < 64 ? Info->NumberOfHandles : 64;
            bool EntryPadReported = false;
            for(ULONG i = 0; i < CheckCount && !EntryPadReported; i++)
            {
                for(SIZE_T j = 0; j < sizeof(Info->Handles[i].TrailingPad); j++)
                {
                    if(Info->Handles[i].TrailingPad[j] != Sentinel)
                    {
                        printf("SystemHandleInformation entry %u padding clobbered: 0x%02X\n",
                               i, Info->Handles[i].TrailingPad[j]);
                        Detected = true;
                        EntryPadReported = true;
                        break;
                    }
                }
            }
        }
        HeapFree(GetProcessHeap(), 0, Snap);
        break;
    }
#endif

    return Detected;
}

int main(int argc, char* argv[])
{
    if(argc == 3 && strcmp(argv[1], "--check-device") == 0)
    {
        char DevicePath[256] = "";
        sprintf_s(DevicePath, "\\\\.\\%s", argv[2]);
        HANDLE hDevice = CreateFileA(DevicePath, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if(hDevice != INVALID_HANDLE_VALUE)
        {
            CloseHandle(hDevice);
            printf("Device %s unexpectedly accessible\n", DevicePath);
            return 1;
        }
        const DWORD LastError = GetLastError();
        printf("Device %s blocked (GetLastError=%lu)\n", DevicePath, LastError);
        return LastError == ERROR_FILE_NOT_FOUND ? 0 : 1;
    }

    if(argc == 2 && strcmp(argv[1], "--native-contracts") == 0)
    {
        const bool ProcessDebugObject = CheckProcessDebugObjectHandle();
        const bool ProcessDebugFlags = CheckProcessDebugFlagsContract();
        const bool ThreadHide = CheckThreadHideFromDebuggerContract();
        const bool ContextContracts = CheckGetContextFailureContract();
        const bool ObjectTypesOverlap = CheckObjectTypesInformationOverlapContract();
        const bool SystemHandleDebugObj = CheckSystemHandleDebugObjectContract();
        const bool HandleTracingClose = CheckHandleTracingAndCloseContract();
        const bool SystemKernelDbg = CheckSystemKernelDebuggerContracts();
        const bool DebugObjHighWater = CheckDebugObjectHighWaterContract();
        const bool QueryToctou = CheckQueryToctouContract();
        const bool GetContextFlagsRace = CheckGetContextFlagsRaceContract();
        const bool PaddingPreserved = CheckPaddingPreservationContract();
        printf("Native contracts: ProcessDebugObject=%d ProcessDebugFlags=%d ThreadHide=%d Context=%d ObjectTypesOverlap=%d SystemHandles=%d HandleTracing=%d KernelDbg=%d HighWater=%d QueryToctou=%d CtxFlagsRace=%d Padding=%d\n",
               ProcessDebugObject, ProcessDebugFlags, ThreadHide, ContextContracts,
               ObjectTypesOverlap, SystemHandleDebugObj, HandleTracingClose, SystemKernelDbg,
               DebugObjHighWater, QueryToctou, GetContextFlagsRace, PaddingPreserved);
        return ProcessDebugObject || ProcessDebugFlags || ThreadHide || ContextContracts ||
               ObjectTypesOverlap || SystemHandleDebugObj || HandleTracingClose || SystemKernelDbg ||
               DebugObjHighWater || QueryToctou || GetContextFlagsRace || PaddingPreserved
               ? 1 : 0;
    }

    char title[256] = "";
    sprintf_s(title, "pid: %d", (int)GetCurrentProcessId());
    SetConsoleTitleA(title);

    BOOL IsWow64 = FALSE;
#ifndef _WIN64
    IsWow64Process(GetCurrentProcess(), &IsWow64);
#endif

    while(1)
    {
        printf("ProcessDebugFlags: %d\n", CheckProcessDebugFlags());
        printf("ProcessDebugFlagsContract: %d\n", CheckProcessDebugFlagsContract());
        printf("ProcessDebugPort: %d\n", CheckProcessDebugPort());
        printf("ProcessDebugObjectHandle: %d\n", CheckProcessDebugObjectHandle());
        printf("NtQueryObject: %d\n", CheckObjectList());
        printf("NtQueryObjectType: %d\n", CheckObjectTypeInformation());
        printf("ObjectTypesOverlap: %d\n", CheckObjectTypesInformationOverlapContract());
        printf("SystemHandleDebugObject: %d\n", CheckSystemHandleDebugObjectContract());
        printf("CheckSystemDebugger: %d\n", CheckSystemDebugger());
        printf("SystemKernelDebuggerContracts: %d\n", CheckSystemKernelDebuggerContracts());
        if(!IsWow64)  // This syscall is not implemented in wow64.dll
            printf("SystemDebugControl: %d\n", CheckSystemDebugControl());
        printf("CheckNtClose: %d\n", CheckNtClose());
        printf("HandleTracingAndClose: %d\n", CheckHandleTracingAndCloseContract());
        printf("ContextContracts: %d\n", CheckGetContextFailureContract());
        printf("GetContextFlagsRace: %d\n", CheckGetContextFlagsRaceContract());
        printf("DebugObjectHighWater: %d\n", CheckDebugObjectHighWaterContract());
        printf("QueryToctou: %d\n", CheckQueryToctouContract());
        printf("PaddingPreservation: %d\n", CheckPaddingPreservationContract());
        printf("ThreadHideContract: %d\n", CheckThreadHideFromDebuggerContract());
        puts("");
        if(argc > 1)
            break;
        Sleep(1000);
    }
    /*int pid=0;
    printf("pid: ");
    scanf("%d", &pid);
    if(OpenProcess(PROCESS_ALL_ACCESS, false, pid))
    puts("OpenProcess OK!");
    else
    puts("OpenProcess FAILED...");
    printf("%u\n", GetCurrentProcessId());*/
    /*HANDLE hDevice=CreateFileA("\\\\.\\TitanHide", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
    if(hDevice==INVALID_HANDLE_VALUE)
    puts("invalid handle...");
    else
    {
    puts("handle ok!");
    printf("pid: ");
    ULONG pid=0;
    scanf("%d", &pid);
    DWORD written=0;
    HIDE_INFO HideInfo;
    HideInfo.Pid=pid;
    HideInfo.Arg=0;
    HideInfo.Command=HidePid;
    HideInfo.Type=HideProcessDebugFlags|HideProcessDebugPort|HideProcessDebugObjectHandle|HideDebugObject;
    WriteFile(hDevice, &HideInfo, sizeof(HIDE_INFO), &written, 0);
    CloseHandle(hDevice);
    }
    system("pause");*/
    return 0;
}
