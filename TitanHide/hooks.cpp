#include "hooks.h"
#include "undocumented.h"
#include "ssdt.h"
#include "hider.h"
#include "threadhidefromdbg.h"
#include "misc.h"
#include "log.h"

static HOOK hNtQueryInformationProcess = 0;
static HOOK hNtSetInformationProcess = 0;
static HOOK hNtQueryInformationThread = 0;
static HOOK hNtQueryObject = 0;
static HOOK hNtQuerySystemInformation = 0;
static HOOK hNtClose = 0;
static HOOK hNtDuplicateObject = 0;
static HOOK hNtSetInformationThread = 0;
static HOOK hNtGetContextThread = 0;
static HOOK hNtSetContextThread = 0;
static HOOK hNtSystemDebugControl = 0;
static HOOK hNtCreateThreadEx = 0;
static KMUTEX gDebugPortMutex;

struct VIRTUAL_THREAD_HIDE_ENTRY
{
    HANDLE ProcessId;
    PETHREAD Thread;
};

// Retain thread identity so an exited thread queried through an open handle
// keeps its virtual state. Entries are released on unhide/unload and bounded.
#define MAX_VIRTUAL_THREAD_HIDE_ENTRIES 4096
struct PENDING_THREAD_HIDE_ENTRY
{
    PETHREAD CreatorThread;
    HANDLE TargetProcessId;
    PETHREAD CreatedThread;
};

#define MAX_PENDING_THREAD_HIDE_ENTRIES 64
static PENDING_THREAD_HIDE_ENTRY gPendingThreadHideEntries[MAX_PENDING_THREAD_HIDE_ENTRIES];
static ULONG gPendingThreadHideCount = 0;
static VIRTUAL_THREAD_HIDE_ENTRY gVirtualThreadHideEntries[MAX_VIRTUAL_THREAD_HIDE_ENTRIES];
static ULONG gVirtualThreadHideEntryCount = 0;
static KSPIN_LOCK gVirtualThreadHideLock;
static bool gProcessNotifyRegistered = false;
static bool gThreadNotifyRegistered = false;

//https://forum.tuts4you.com/topic/40011-debugme-vmprotect-312-build-886-anti-debug-method-improved/#comment-192824
//https://github.com/x64dbg/ScyllaHide/issues/47
//https://github.com/mrexodia/TitanHide/issues/27
#define BACKUP_RETURNLENGTH() \
    ULONG TempReturnLength = 0; \
    if(ARGUMENT_PRESENT(ReturnLength)) \
    { \
        ProbeForWrite(ReturnLength, sizeof(ULONG), 1); \
        TempReturnLength = *ReturnLength; \
    }

#define RESTORE_RETURNLENGTH() \
    if(ARGUMENT_PRESENT(ReturnLength)) \
        (*ReturnLength) = TempReturnLength

#define OBJ_PROTECT_CLOSE 0x00000001L

static bool RangesOverlap(
    const void* First,
    SIZE_T FirstSize,
    const void* Second,
    SIZE_T SecondSize)
{
    if(First == nullptr || Second == nullptr)
        return false;

    const ULONG_PTR FirstAddress = (ULONG_PTR)First;
    const ULONG_PTR SecondAddress = (ULONG_PTR)Second;
    if(FirstAddress <= SecondAddress)
        return SecondAddress - FirstAddress < FirstSize;
    return FirstAddress - SecondAddress < SecondSize;
}

struct DEBUG_OBJECT_TYPE_SIGNATURE
{
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
};

static DEBUG_OBJECT_TYPE_SIGNATURE gDebugObjectTypeSignature = {};
static bool gDebugObjectTypeSignatureValid = false;

static bool TypeFieldMatches(
    const void* Field,
    const void* Expected,
    SIZE_T Size,
    PULONG ReturnLength)
{
    return RangesOverlap(Field, Size, ReturnLength, sizeof(ULONG)) ||
           RtlCompareMemory(Field, Expected, Size) == Size;
}

static bool IsDebugObjectTypeDescriptor(
    const OBJECT_TYPE_INFORMATION* TypeInformation,
    PULONG ReturnLength,
    const DEBUG_OBJECT_TYPE_SIGNATURE* Signature)
{
    if(!gDebugObjectTypeSignatureValid)
        return false;

    return TypeFieldMatches(&TypeInformation->InvalidAttributes,
                            &Signature->InvalidAttributes,
                            sizeof(Signature->InvalidAttributes),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->GenericMapping,
                            &Signature->GenericMapping,
                            sizeof(Signature->GenericMapping),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->ValidAccessMask,
                            &Signature->ValidAccessMask,
                            sizeof(Signature->ValidAccessMask),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->SecurityRequired,
                            &Signature->SecurityRequired,
                            sizeof(Signature->SecurityRequired),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->MaintainHandleCount,
                            &Signature->MaintainHandleCount,
                            sizeof(Signature->MaintainHandleCount),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->TypeIndex,
                            &Signature->TypeIndex,
                            sizeof(Signature->TypeIndex),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->PoolType,
                            &Signature->PoolType,
                            sizeof(Signature->PoolType),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->DefaultPagedPoolCharge,
                            &Signature->DefaultPagedPoolCharge,
                            sizeof(Signature->DefaultPagedPoolCharge),
                            ReturnLength) &&
           TypeFieldMatches(&TypeInformation->DefaultNonPagedPoolCharge,
                            &Signature->DefaultNonPagedPoolCharge,
                            sizeof(Signature->DefaultNonPagedPoolCharge),
                            ReturnLength);
}

static bool IsDebugObjectTypeInformation(
    OBJECT_TYPE_INFORMATION* TypeInformation,
    ULONG ObjectInformationLength,
    PULONG ReturnLength,
    const UNICODE_STRING* DebugObject,
    const DEBUG_OBJECT_TYPE_SIGNATURE* Signature)
{
    if(ObjectInformationLength < sizeof(OBJECT_TYPE_INFORMATION))
        return false;

    ProbeForRead(TypeInformation, sizeof(OBJECT_TYPE_INFORMATION), 1);
    if(IsDebugObjectTypeDescriptor(TypeInformation, ReturnLength, Signature))
        return true;

    if(ObjectInformationLength < sizeof(OBJECT_TYPE_INFORMATION) + DebugObject->Length ||
            TypeInformation->TypeName.Length != DebugObject->Length)
    {
        return false;
    }

    // NtQueryObject stores the type name directly after the fixed-size structure.
    // Do not use TypeName.Buffer here: ReturnLength is written last by the kernel
    // and callers may deliberately overlap it with that pointer.
    WCHAR* InlineTypeName = (WCHAR*)(TypeInformation + 1);
    if(RangesOverlap(InlineTypeName, DebugObject->Length, ReturnLength, sizeof(ULONG)))
        return false;
    ProbeForRead(InlineTypeName, DebugObject->Length, 1);
    return RtlCompareMemory(InlineTypeName, DebugObject->Buffer, DebugObject->Length) == DebugObject->Length;
}

static void InitializeDebugObjectTypeSignature()
{
    gDebugObjectTypeSignatureValid = false;
    RtlZeroMemory(&gDebugObjectTypeSignature,
                  sizeof(gDebugObjectTypeSignature));

    ULONG BufferSize = 0;
    NTSTATUS Status = ZwQueryObject(
                          nullptr,
                          (OBJECT_INFORMATION_CLASS)ObjectTypesInformation,
                          nullptr,
                          0,
                          &BufferSize);
    if(Status != STATUS_INFO_LENGTH_MISMATCH || BufferSize == 0)
        return;

    constexpr ULONG MaximumBufferSize = 1024 * 1024;
    for(ULONG Attempt = 0; Attempt < 4; Attempt++)
    {
        if(BufferSize > MaximumBufferSize || BufferSize > MAXULONG - PAGE_SIZE)
            return;
        BufferSize += PAGE_SIZE;

        OBJECT_ALL_INFORMATION* AllInformation =
            (OBJECT_ALL_INFORMATION*)ExAllocatePoolWithTag(
                PagedPool,
                BufferSize,
                'tObT');
        if(AllInformation == nullptr)
            return;

        ULONG RequiredSize = 0;
        Status = ZwQueryObject(
                     nullptr,
                     (OBJECT_INFORMATION_CLASS)ObjectTypesInformation,
                     AllInformation,
                     BufferSize,
                     &RequiredSize);
        if(Status == STATUS_INFO_LENGTH_MISMATCH)
        {
            ExFreePoolWithTag(AllInformation, 'tObT');
            BufferSize = RequiredSize > BufferSize ? RequiredSize : BufferSize;
            continue;
        }
        if(!NT_SUCCESS(Status))
        {
            ExFreePoolWithTag(AllInformation, 'tObT');
            return;
        }

        const UNICODE_STRING DebugObject = RTL_CONSTANT_STRING(L"DebugObject");
        unsigned char* BufferStart = (unsigned char*)AllInformation;
        unsigned char* BufferEnd = BufferStart + BufferSize;
        unsigned char* Location =
            (unsigned char*)AllInformation->ObjectTypeInformation;
        for(ULONG i = 0; i < AllInformation->NumberOfObjects; i++)
        {
            if(Location > BufferEnd ||
                    (SIZE_T)(BufferEnd - Location) < sizeof(OBJECT_TYPE_INFORMATION))
            {
                break;
            }

            OBJECT_TYPE_INFORMATION* TypeInformation =
                (OBJECT_TYPE_INFORMATION*)Location;
            unsigned char* Name = (unsigned char*)TypeInformation->TypeName.Buffer;
            if(Name < BufferStart || Name > BufferEnd ||
                    TypeInformation->TypeName.Length > (SIZE_T)(BufferEnd - Name) ||
                    TypeInformation->TypeName.MaximumLength >
                        (SIZE_T)(BufferEnd - Name))
            {
                break;
            }

            if(RtlEqualUnicodeString(&TypeInformation->TypeName,
                                     &DebugObject,
                                     FALSE))
            {
                gDebugObjectTypeSignature.InvalidAttributes =
                    TypeInformation->InvalidAttributes;
                gDebugObjectTypeSignature.GenericMapping =
                    TypeInformation->GenericMapping;
                gDebugObjectTypeSignature.ValidAccessMask =
                    TypeInformation->ValidAccessMask;
                gDebugObjectTypeSignature.SecurityRequired =
                    TypeInformation->SecurityRequired;
                gDebugObjectTypeSignature.MaintainHandleCount =
                    TypeInformation->MaintainHandleCount;
                gDebugObjectTypeSignature.TypeIndex =
                    TypeInformation->TypeIndex;
                gDebugObjectTypeSignature.PoolType =
                    TypeInformation->PoolType;
                gDebugObjectTypeSignature.DefaultPagedPoolCharge =
                    TypeInformation->DefaultPagedPoolCharge;
                gDebugObjectTypeSignature.DefaultNonPagedPoolCharge =
                    TypeInformation->DefaultNonPagedPoolCharge;
                gDebugObjectTypeSignatureValid = true;
                break;
            }

            ULONG_PTR Next = (ULONG_PTR)Name +
                             TypeInformation->TypeName.MaximumLength;
            Next = (Next + sizeof(void*) - 1) & -(LONG_PTR)sizeof(void*);
            if(Next <= (ULONG_PTR)Location || Next > (ULONG_PTR)BufferEnd)
                break;
            Location = (unsigned char*)Next;
        }

        ExFreePoolWithTag(AllInformation, 'tObT');
        return;
    }
}

static void RemoveVirtualThreadHide(PETHREAD Thread)
{
    PETHREAD RemovedThread = nullptr;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    for(ULONG i = 0; i < gVirtualThreadHideEntryCount; i++)
    {
        if(gVirtualThreadHideEntries[i].Thread == Thread)
        {
            RemovedThread = gVirtualThreadHideEntries[i].Thread;
            gVirtualThreadHideEntries[i] =
                gVirtualThreadHideEntries[--gVirtualThreadHideEntryCount];
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
    if(RemovedThread != nullptr)
        ObDereferenceObject(RemovedThread);
}

static bool PushPendingThreadHide(PETHREAD CreatorThread, HANDLE TargetProcessId)
{
    bool Pushed = false;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    if(gPendingThreadHideCount < MAX_PENDING_THREAD_HIDE_ENTRIES)
    {
        PENDING_THREAD_HIDE_ENTRY& Entry = gPendingThreadHideEntries[gPendingThreadHideCount++];
        Entry.CreatorThread = CreatorThread;
        Entry.TargetProcessId = TargetProcessId;
        Entry.CreatedThread = nullptr;
        Pushed = true;
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
    return Pushed;
}

static void PopPendingThreadHide(
    PETHREAD CreatorThread,
    HANDLE TargetProcessId,
    PETHREAD* CreatedThread)
{
    *CreatedThread = nullptr;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    for(ULONG i = 0; i < gPendingThreadHideCount; i++)
    {
        if(gPendingThreadHideEntries[i].CreatorThread == CreatorThread &&
                gPendingThreadHideEntries[i].TargetProcessId == TargetProcessId)
        {
            *CreatedThread = gPendingThreadHideEntries[i].CreatedThread;
            gPendingThreadHideEntries[i] =
                gPendingThreadHideEntries[--gPendingThreadHideCount];
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
}

static VOID NTAPI ThreadNotifyCallback(
    IN HANDLE ProcessId,
    IN HANDLE ThreadId,
    IN BOOLEAN Create)
{
    if(!Create || *(volatile ULONG*)&gPendingThreadHideCount == 0)
        return;

    const PETHREAD CreatorThread = PsGetCurrentThread();
    bool Match = false;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    for(ULONG i = 0; i < gPendingThreadHideCount; i++)
    {
        if(gPendingThreadHideEntries[i].CreatorThread == CreatorThread &&
                gPendingThreadHideEntries[i].TargetProcessId == ProcessId &&
                gPendingThreadHideEntries[i].CreatedThread == nullptr)
        {
            Match = true;
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);

    if(!Match)
        return;

    PETHREAD NewThread = nullptr;
    if(!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &NewThread)))
        return;

    if(Hooks::RegisterVirtualThreadHide(NewThread))
    {
        KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
        for(ULONG i = 0; i < gPendingThreadHideCount; i++)
        {
            if(gPendingThreadHideEntries[i].CreatorThread == CreatorThread &&
                    gPendingThreadHideEntries[i].TargetProcessId == ProcessId &&
                    gPendingThreadHideEntries[i].CreatedThread == nullptr)
            {
                gPendingThreadHideEntries[i].CreatedThread = NewThread;
                break;
            }
        }
        KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
    }
    ObDereferenceObject(NewThread);
}

static VOID NTAPI ProcessNotifyCallback(
    IN HANDLE ParentId,
    IN HANDLE ProcessId,
    IN BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ParentId);
    if(!Create)
    {
        Hider::ProcessTerminated((ULONG)(ULONG_PTR)ProcessId);
        Hooks::ClearVirtualThreadHides((ULONG)(ULONG_PTR)ProcessId, false);
        Hooks::ClearVirtualDebugRegisters((ULONG)(ULONG_PTR)ProcessId, false);
    }
}

bool Hooks::RegisterVirtualThreadHide(PETHREAD Thread)
{
    VIRTUAL_THREAD_HIDE_ENTRY Entry;
    Entry.ProcessId = PsGetProcessId(PsGetThreadProcess(Thread));
    Entry.Thread = Thread;
    const ULONG ProcessId = (ULONG)(ULONG_PTR)Entry.ProcessId;
    if(!Hider::IsHidden(ProcessId, HideThreadHideFromDebugger))
        return false;

    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    for(ULONG i = 0; i < gVirtualThreadHideEntryCount; i++)
    {
        if(gVirtualThreadHideEntries[i].Thread == Thread)
        {
            KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
            if(!Hider::IsHidden(ProcessId, HideThreadHideFromDebugger))
            {
                RemoveVirtualThreadHide(Thread);
                return false;
            }
            return true;
        }
    }

    // Prefer live-thread coverage when the bounded table is full. Evicting an
    // exited entry can only affect a surviving handle after deliberate table
    // exhaustion and never applies the physical one-way flag.
    PETHREAD EvictedThread = nullptr;
    if(gVirtualThreadHideEntryCount == MAX_VIRTUAL_THREAD_HIDE_ENTRIES)
    {
        for(ULONG i = 0; i < gVirtualThreadHideEntryCount; i++)
        {
            if(PsIsThreadTerminating(gVirtualThreadHideEntries[i].Thread))
            {
                EvictedThread = gVirtualThreadHideEntries[i].Thread;
                gVirtualThreadHideEntries[i] =
                    gVirtualThreadHideEntries[--gVirtualThreadHideEntryCount];
                break;
            }
        }
    }

    const bool Registered =
        gVirtualThreadHideEntryCount < MAX_VIRTUAL_THREAD_HIDE_ENTRIES;
    if(Registered)
    {
        ObReferenceObject(Thread);
        gVirtualThreadHideEntries[gVirtualThreadHideEntryCount++] = Entry;
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
    if(EvictedThread != nullptr)
        ObDereferenceObject(EvictedThread);

    // Unhide can race with registration. Remove only this thread if protection
    // ended so a subsequent HidePid is not wiped out; never apply the physical flag.
    if(Registered && !Hider::IsHidden(ProcessId, HideThreadHideFromDebugger))
    {
        RemoveVirtualThreadHide(Thread);
        return false;
    }
    return Registered;
}

void Hooks::ClearVirtualThreadHides(ULONG ProcessId, bool AllProcesses)
{
    while(true)
    {
        PETHREAD Thread = nullptr;
        KIRQL Irql;
        KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
        for(ULONG i = 0; i < gVirtualThreadHideEntryCount; i++)
        {
            if(AllProcesses ||
                    gVirtualThreadHideEntries[i].ProcessId ==
                        (HANDLE)(ULONG_PTR)ProcessId)
            {
                Thread = gVirtualThreadHideEntries[i].Thread;
                gVirtualThreadHideEntries[i] =
                    gVirtualThreadHideEntries[--gVirtualThreadHideEntryCount];
                break;
            }
        }
        KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);

        if(Thread == nullptr)
            break;
        ObDereferenceObject(Thread);
    }
}

static bool HasVirtualThreadHide(PETHREAD Thread)
{
    bool Found = false;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualThreadHideLock, &Irql);
    for(ULONG i = 0; i < gVirtualThreadHideEntryCount; i++)
    {
        if(gVirtualThreadHideEntries[i].Thread == Thread)
        {
            Found = true;
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualThreadHideLock, Irql);
    return Found;
}

struct VIRTUAL_DEBUG_REGISTERS
{
    ULONG64 Dr0;
    ULONG64 Dr1;
    ULONG64 Dr2;
    ULONG64 Dr3;
    ULONG64 Dr6;
    ULONG64 Dr7;
};

struct VIRTUAL_DEBUG_REGISTERS_ENTRY
{
    HANDLE ProcessId;
    PETHREAD Thread;
    VIRTUAL_DEBUG_REGISTERS Registers;
};

static constexpr ULONG MAX_VIRTUAL_DEBUG_REGISTERS_ENTRIES = 4096;
static VIRTUAL_DEBUG_REGISTERS_ENTRY gVirtualDebugRegistersEntries[MAX_VIRTUAL_DEBUG_REGISTERS_ENTRIES];
static ULONG gVirtualDebugRegistersEntryCount = 0;
static KSPIN_LOCK gVirtualDebugRegistersLock;

static void RemoveVirtualDebugRegisters(PETHREAD Thread)
{
    PETHREAD RemovedThread = nullptr;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualDebugRegistersLock, &Irql);
    for(ULONG i = 0; i < gVirtualDebugRegistersEntryCount; i++)
    {
        if(gVirtualDebugRegistersEntries[i].Thread == Thread)
        {
            RemovedThread = gVirtualDebugRegistersEntries[i].Thread;
            gVirtualDebugRegistersEntries[i] =
                gVirtualDebugRegistersEntries[--gVirtualDebugRegistersEntryCount];
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualDebugRegistersLock, Irql);
    if(RemovedThread != nullptr)
        ObDereferenceObject(RemovedThread);
}

static void SetVirtualDebugRegisters(
    PETHREAD Thread,
    const VIRTUAL_DEBUG_REGISTERS* Registers,
    bool Active)
{
    if(!Active)
    {
        RemoveVirtualDebugRegisters(Thread);
        return;
    }

    const HANDLE ProcessIdHandle = PsGetProcessId(PsGetThreadProcess(Thread));
    const ULONG ProcessId = (ULONG)(ULONG_PTR)ProcessIdHandle;
    if(!Hider::IsHidden(ProcessId, HideNtSetContextThread))
    {
        RemoveVirtualDebugRegisters(Thread);
        return;
    }

    PETHREAD EvictedThread = nullptr;
    bool Stored = false;
    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualDebugRegistersLock, &Irql);
    for(ULONG i = 0; i < gVirtualDebugRegistersEntryCount; i++)
    {
        if(gVirtualDebugRegistersEntries[i].Thread == Thread)
        {
            gVirtualDebugRegistersEntries[i].Registers = *Registers;
            Stored = true;
            break;
        }
    }

    if(!Stored)
    {
        if(gVirtualDebugRegistersEntryCount == MAX_VIRTUAL_DEBUG_REGISTERS_ENTRIES)
        {
            for(ULONG i = 0; i < gVirtualDebugRegistersEntryCount; i++)
            {
                if(PsIsThreadTerminating(gVirtualDebugRegistersEntries[i].Thread))
                {
                    EvictedThread = gVirtualDebugRegistersEntries[i].Thread;
                    gVirtualDebugRegistersEntries[i] =
                        gVirtualDebugRegistersEntries[--gVirtualDebugRegistersEntryCount];
                    break;
                }
            }
        }

        if(gVirtualDebugRegistersEntryCount < MAX_VIRTUAL_DEBUG_REGISTERS_ENTRIES)
        {
            ObReferenceObject(Thread);
            VIRTUAL_DEBUG_REGISTERS_ENTRY& Entry =
                gVirtualDebugRegistersEntries[gVirtualDebugRegistersEntryCount++];
            Entry.ProcessId = ProcessIdHandle;
            Entry.Thread = Thread;
            Entry.Registers = *Registers;
            Stored = true;
        }
    }
    KeReleaseSpinLock(&gVirtualDebugRegistersLock, Irql);

    if(EvictedThread != nullptr)
        ObDereferenceObject(EvictedThread);

    if(Stored && !Hider::IsHidden(ProcessId, HideNtSetContextThread))
        RemoveVirtualDebugRegisters(Thread);
}

static void RecordVirtualDebugRegistersForHandle(
    HANDLE ThreadHandle,
    const VIRTUAL_DEBUG_REGISTERS* Registers,
    bool Active)
{
    PETHREAD Thread = nullptr;
    if(NT_SUCCESS(ObReferenceObjectByHandle(
                      ThreadHandle,
                      0,
                      *PsThreadType,
                      ExGetPreviousMode(),
                      (PVOID*)&Thread,
                      nullptr)))
    {
        SetVirtualDebugRegisters(Thread, Registers, Active);
        ObDereferenceObject(Thread);
    }
}

static void QueryVirtualDebugRegistersForHandle(
    HANDLE ThreadHandle,
    VIRTUAL_DEBUG_REGISTERS* OutRegisters)
{
    *OutRegisters = {};
    PETHREAD Thread = nullptr;
    if(!NT_SUCCESS(ObReferenceObjectByHandle(
                       ThreadHandle,
                       0,
                       *PsThreadType,
                       ExGetPreviousMode(),
                       (PVOID*)&Thread,
                       nullptr)))
    {
        return;
    }

    KIRQL Irql;
    KeAcquireSpinLock(&gVirtualDebugRegistersLock, &Irql);
    for(ULONG i = 0; i < gVirtualDebugRegistersEntryCount; i++)
    {
        if(gVirtualDebugRegistersEntries[i].Thread == Thread)
        {
            *OutRegisters = gVirtualDebugRegistersEntries[i].Registers;
            break;
        }
    }
    KeReleaseSpinLock(&gVirtualDebugRegistersLock, Irql);
    ObDereferenceObject(Thread);
}

void Hooks::ClearVirtualDebugRegisters(ULONG ProcessId, bool AllProcesses)
{
    while(true)
    {
        PETHREAD Thread = nullptr;
        KIRQL Irql;
        KeAcquireSpinLock(&gVirtualDebugRegistersLock, &Irql);
        for(ULONG i = 0; i < gVirtualDebugRegistersEntryCount; i++)
        {
            if(AllProcesses ||
                    gVirtualDebugRegistersEntries[i].ProcessId ==
                        (HANDLE)(ULONG_PTR)ProcessId)
            {
                Thread = gVirtualDebugRegistersEntries[i].Thread;
                gVirtualDebugRegistersEntries[i] =
                    gVirtualDebugRegistersEntries[--gVirtualDebugRegistersEntryCount];
                break;
            }
        }
        KeReleaseSpinLock(&gVirtualDebugRegistersLock, Irql);

        if(Thread == nullptr)
            break;
        ObDereferenceObject(Thread);
    }
}

static bool SanitizeNativeDebugRegisters(
    const PCONTEXT Context,
    VIRTUAL_DEBUG_REGISTERS* OutRegisters)
{
    *OutRegisters = {};
#ifdef _WIN64
    const ULONG64 Dr0 = Context->Dr0 < MmUserProbeAddress ? Context->Dr0 : 0;
    const ULONG64 Dr1 = Context->Dr1 < MmUserProbeAddress ? Context->Dr1 : 0;
    const ULONG64 Dr2 = Context->Dr2 < MmUserProbeAddress ? Context->Dr2 : 0;
    const ULONG64 Dr3 = Context->Dr3 < MmUserProbeAddress ? Context->Dr3 : 0;
    const ULONG64 Dr7 = Context->Dr7 & 0xFFFF0355ULL;
    if((Dr7 & 0x55ULL) == 0)
        return false;
    OutRegisters->Dr0 = Dr0;
    OutRegisters->Dr1 = Dr1;
    OutRegisters->Dr2 = Dr2;
    OutRegisters->Dr3 = Dr3;
    OutRegisters->Dr6 = 0xFFFF0FF0ULL;
    OutRegisters->Dr7 = Dr7 | 0x400ULL;
    return true;
#else
    const ULONG Dr0 = Context->Dr0 < MmUserProbeAddress ? Context->Dr0 : 0;
    const ULONG Dr1 = Context->Dr1 < MmUserProbeAddress ? Context->Dr1 : 0;
    const ULONG Dr2 = Context->Dr2 < MmUserProbeAddress ? Context->Dr2 : 0;
    const ULONG Dr3 = Context->Dr3 < MmUserProbeAddress ? Context->Dr3 : 0;
    ULONG Dr7 = Context->Dr7 & 0xFFFF0155UL;
    if(Dr0 == 0 && Dr1 == 0 && Dr2 == 0 && Dr3 == 0 && Dr7 == 0)
        return false;
    if(Dr7 == 0)
        Dr7 = 0x100UL;
    OutRegisters->Dr0 = Dr0;
    OutRegisters->Dr1 = Dr1;
    OutRegisters->Dr2 = Dr2;
    OutRegisters->Dr3 = Dr3;
    OutRegisters->Dr6 = 0xFFFF0FF0ULL;
    OutRegisters->Dr7 = Dr7;
    return true;
#endif
}

#ifdef _WIN64
static bool SanitizeWow64DebugRegisters(
    const PWOW64_CONTEXT Context,
    VIRTUAL_DEBUG_REGISTERS* OutRegisters)
{
    *OutRegisters = {};
    const ULONG Dr0 = Context->Dr0;
    const ULONG Dr1 = Context->Dr1;
    const ULONG Dr2 = Context->Dr2;
    const ULONG Dr3 = Context->Dr3;
    ULONG Dr7 = Context->Dr7 & 0xFFFF0155UL;
    if(Dr0 == 0 && Dr1 == 0 && Dr2 == 0 && Dr3 == 0 && Dr7 == 0)
        return false;
    if(Dr7 == 0)
        Dr7 = 0x100UL;
    OutRegisters->Dr0 = Dr0;
    OutRegisters->Dr1 = Dr1;
    OutRegisters->Dr2 = Dr2;
    OutRegisters->Dr3 = Dr3;
    OutRegisters->Dr6 = 0xFFFF0FF0ULL;
    OutRegisters->Dr7 = Dr7;
    return true;
}
#endif

static void RegisterCreatedVirtualThreadHide(
    PHANDLE ThreadHandle,
    bool ResumeCreatedThread)
{
    HANDLE CreatedThreadHandle = nullptr;
    bool HandleRead = false;
    __try
    {
        ProbeForRead(ThreadHandle, sizeof(HANDLE), 1);
        CreatedThreadHandle = *ThreadHandle;
        HandleRead = true;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        NOTHING;
    }

    if(!HandleRead)
        return;

    PETHREAD Thread = nullptr;
    NTSTATUS Status = ObReferenceObjectByHandle(
                          CreatedThreadHandle,
                          0,
                          *PsThreadType,
                          ExGetPreviousMode(),
                          (PVOID*)&Thread,
                          nullptr);
    if(NT_SUCCESS(Status))
    {
        // Keep the physical flag clear even if the bounded virtual-state
        // table is exhausted. Debugger visibility takes precedence.
        Hooks::RegisterVirtualThreadHide(Thread);
        ObDereferenceObject(Thread);
    }

    if(ResumeCreatedThread)
        Undocumented::NtResumeThread(CreatedThreadHandle, nullptr);
}

enum STRIPPED_CONTEXT_COPY_RESULT
{
    StrippedContextCopySucceeded,
    StrippedContextCopyPassthrough,
    StrippedContextCopyAllocFailed,
    StrippedContextCopyFaulted
};

// Copy into a temporary user-mode RW buffer so PAGE_READONLY Context inputs
// cannot bypass CONTEXT_DEBUG_REGISTERS stripping and user memory is never
// mutated in-place. When CONTEXT_XSTATE (0x40) is set, preserve the entire
// CONTEXT_EX region and its 64-byte alignment so AVX/extended state remains
// intact for both native CONTEXT and WOW64_CONTEXT callers.
static STRIPPED_CONTEXT_COPY_RESULT AllocateStrippedContextCopy(
    IN PVOID Context,
    IN SIZE_T ContextSize,
    IN SIZE_T ContextFlagsOffset,
    IN ULONG OriginalContextFlags,
    OUT PVOID* OutAllocation,
    OUT PVOID* OutCopiedContext,
    OUT NTSTATUS* OutStatus,
    OUT PVOID* OutCopySource = nullptr,
    OUT PVOID* OutCopiedBase = nullptr,
    OUT SIZE_T* OutCopyLength = nullptr)
{
    *OutAllocation = nullptr;
    *OutCopiedContext = nullptr;
    *OutStatus = STATUS_UNSUCCESSFUL;
    if(OutCopySource != nullptr)
        *OutCopySource = nullptr;
    if(OutCopiedBase != nullptr)
        *OutCopiedBase = nullptr;
    if(OutCopyLength != nullptr)
        *OutCopyLength = 0;

    PUCHAR CopySource = (PUCHAR)Context;
    SIZE_T CopyLength = ContextSize;
    SIZE_T ContextOffsetInCopy = 0;

    if((OriginalContextFlags & 0x40) != 0)
    {
        struct CONTEXT_CHUNK_LOCAL
        {
            LONG Offset;
            ULONG Length;
        };
        struct CONTEXT_EX_LOCAL
        {
            CONTEXT_CHUNK_LOCAL All;
            CONTEXT_CHUNK_LOCAL Legacy;
            CONTEXT_CHUNK_LOCAL XState;
        };

        CONTEXT_EX_LOCAL ContextEx = {};
        const PUCHAR ContextExAddress = (PUCHAR)Context + ContextSize;
        __try
        {
            ProbeForRead(ContextExAddress, sizeof(ContextEx), 1);
            RtlCopyMemory(&ContextEx, ContextExAddress, sizeof(ContextEx));
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            return StrippedContextCopyPassthrough;
        }

        constexpr ULONG MaximumExtendedContextSize = 64 * 1024;
        if(ContextEx.All.Offset > -(LONG)ContextSize ||
                ContextEx.All.Length < ContextSize + sizeof(ContextEx) ||
                ContextEx.All.Length > MaximumExtendedContextSize)
        {
            return StrippedContextCopyPassthrough;
        }

        const ULONG_PTR AllStartAddress =
            (ULONG_PTR)ContextExAddress + (LONG_PTR)ContextEx.All.Offset;
        if(AllStartAddress > (ULONG_PTR)Context ||
                AllStartAddress >= MmUserProbeAddress ||
                MmUserProbeAddress - AllStartAddress < ContextEx.All.Length)
        {
            return StrippedContextCopyPassthrough;
        }

        const SIZE_T OffsetInAll = (SIZE_T)((ULONG_PTR)Context - AllStartAddress);
        if(OffsetInAll > ContextEx.All.Length - ContextSize - sizeof(ContextEx))
            return StrippedContextCopyPassthrough;

        CopySource = (PUCHAR)AllStartAddress;
        CopyLength = ContextEx.All.Length;
        ContextOffsetInCopy = OffsetInAll;
    }

    const SIZE_T AlignOffset = (ULONG_PTR)CopySource & 63;
    PVOID UserAllocation = nullptr;
    SIZE_T RegionSize = AlignOffset + CopyLength;
    if(!NT_SUCCESS(ZwAllocateVirtualMemory(
                       NtCurrentProcess(),
                       &UserAllocation,
                       0,
                       &RegionSize,
                       MEM_COMMIT | MEM_RESERVE,
                       PAGE_READWRITE)))
    {
        return StrippedContextCopyAllocFailed;
    }

    __try
    {
        ProbeForRead(CopySource, CopyLength, 1);
        PUCHAR CopiedBase = (PUCHAR)UserAllocation + AlignOffset;
        RtlCopyMemory(CopiedBase, CopySource, CopyLength);
        PUCHAR CopiedContext = CopiedBase + ContextOffsetInCopy;
        *(PULONG)(CopiedContext + ContextFlagsOffset) &= ~0x10; //CONTEXT_DEBUG_REGISTERS ^ CONTEXT_AMD64/CONTEXT_i386
        *OutAllocation = UserAllocation;
        *OutCopiedContext = CopiedContext;
        *OutStatus = STATUS_SUCCESS;
        if(OutCopySource != nullptr)
            *OutCopySource = CopySource;
        if(OutCopiedBase != nullptr)
            *OutCopiedBase = CopiedBase;
        if(OutCopyLength != nullptr)
            *OutCopyLength = CopyLength;
        return StrippedContextCopySucceeded;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        *OutStatus = GetExceptionCode();
        RegionSize = 0;
        ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
        return StrippedContextCopyFaulted;
    }
}

static NTSTATUS NTAPI HookNtQueryInformationThread(
    IN HANDLE ThreadHandle,
    IN THREADINFOCLASS ThreadInformationClass,
    IN OUT PVOID ThreadInformation,
    IN ULONG ThreadInformationLength,
    OUT PULONG ReturnLength OPTIONAL)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtQueryInformationThread(
                   ThreadHandle,
                   ThreadInformationClass,
                   ThreadInformation,
                   ThreadInformationLength,
                   ReturnLength);

    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();

#ifdef _WIN64 // ThreadWow64Context returns STATUS_INVALID_INFO_CLASS on x86, and STATUS_INVALID_PARAMETER if PreviousMode is kernel
    if(ThreadInformationClass == ThreadWow64Context &&
            ThreadInformation != nullptr &&
            ThreadInformationLength == sizeof(WOW64_CONTEXT) &&
            Hider::IsHidden(pid, HideNtGetContextThread) &&
            Hider::IsHidden(Misc::GetProcessIDFromThreadHandle(ThreadHandle), HideNtGetContextThread))
    {
        PWOW64_CONTEXT Wow64Context = (PWOW64_CONTEXT)ThreadInformation;
        if(((ULONG_PTR)Wow64Context & (TYPE_ALIGNMENT(WOW64_CONTEXT) - 1)) != 0)
            return Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);

        ULONG OriginalContextFlags = 0;
        __try
        {
            ProbeForRead(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
            OriginalContextFlags = Wow64Context->ContextFlags;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            return Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
        }

        if((OriginalContextFlags & 0x10) == 0)
            return Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);

        Log("NtGetContextThread by %d\r\n", pid);

        PVOID UserAllocation = nullptr;
        PVOID CopiedContext = nullptr;
        PVOID CopySource = nullptr;
        PVOID CopiedBase = nullptr;
        SIZE_T CopyLength = 0;
        NTSTATUS CopyStatus = STATUS_UNSUCCESSFUL;
        const STRIPPED_CONTEXT_COPY_RESULT CopyResult =
            AllocateStrippedContextCopy(Wow64Context,
                                        sizeof(WOW64_CONTEXT),
                                        FIELD_OFFSET(WOW64_CONTEXT, ContextFlags),
                                        OriginalContextFlags,
                                        &UserAllocation,
                                        &CopiedContext,
                                        &CopyStatus,
                                        &CopySource,
                                        &CopiedBase,
                                        &CopyLength);
        if(CopyResult == StrippedContextCopyPassthrough)
            return Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);
        if(CopyResult == StrippedContextCopyFaulted)
            return CopyStatus;
        if(CopyResult == StrippedContextCopySucceeded)
        {
            if(ARGUMENT_PRESENT(ReturnLength))
            {
                NTSTATUS ProbeStatus = STATUS_SUCCESS;
                __try
                {
                    ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                }
                __except(EXCEPTION_EXECUTE_HANDLER)
                {
                    ProbeStatus = GetExceptionCode();
                }
                if(!NT_SUCCESS(ProbeStatus))
                {
                    SIZE_T RegionSize = 0;
                    ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
                    return ProbeStatus;
                }
            }

            NTSTATUS Status = Undocumented::NtQueryInformationThread(
                                  ThreadHandle,
                                  ThreadInformationClass,
                                  CopiedContext,
                                  ThreadInformationLength,
                                  nullptr);
            if(NT_SUCCESS(Status))
            {
                VIRTUAL_DEBUG_REGISTERS VirtualDrs;
                QueryVirtualDebugRegistersForHandle(ThreadHandle, &VirtualDrs);
                __try
                {
                    PWOW64_CONTEXT OutWow64 = (PWOW64_CONTEXT)CopiedContext;
                    OutWow64->ContextFlags = OriginalContextFlags;
                    OutWow64->Dr0 = (ULONG)VirtualDrs.Dr0;
                    OutWow64->Dr1 = (ULONG)VirtualDrs.Dr1;
                    OutWow64->Dr2 = (ULONG)VirtualDrs.Dr2;
                    OutWow64->Dr3 = (ULONG)VirtualDrs.Dr3;
                    OutWow64->Dr6 = (ULONG)VirtualDrs.Dr6;
                    OutWow64->Dr7 = (ULONG)VirtualDrs.Dr7;

                    ProbeForWrite(CopySource, CopyLength, 1);
                    if(ARGUMENT_PRESENT(ReturnLength))
                        ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                    RtlCopyMemory(CopySource, CopiedBase, CopyLength);
                    if(ARGUMENT_PRESENT(ReturnLength))
                        *ReturnLength = sizeof(WOW64_CONTEXT);
                }
                __except(EXCEPTION_EXECUTE_HANDLER)
                {
                    Status = GetExceptionCode();
                }
            }
            SIZE_T RegionSize = 0;
            ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
            return Status;
        }

        bool ContextFlagsModified = false;
        __try
        {
            ProbeForWrite(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
            Wow64Context->ContextFlags = OriginalContextFlags & ~0x10;
            ContextFlagsModified = true;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            NOTHING;
        }

        const NTSTATUS Status = Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);

        if(ContextFlagsModified)
        {
            __try
            {
                ProbeForWrite(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
                Wow64Context->ContextFlags = OriginalContextFlags;
                if(NT_SUCCESS(Status))
                {
                    VIRTUAL_DEBUG_REGISTERS VirtualDrs;
                    QueryVirtualDebugRegistersForHandle(ThreadHandle, &VirtualDrs);
                    Wow64Context->Dr0 = (ULONG)VirtualDrs.Dr0;
                    Wow64Context->Dr1 = (ULONG)VirtualDrs.Dr1;
                    Wow64Context->Dr2 = (ULONG)VirtualDrs.Dr2;
                    Wow64Context->Dr3 = (ULONG)VirtualDrs.Dr3;
                    Wow64Context->Dr6 = (ULONG)VirtualDrs.Dr6;
                    Wow64Context->Dr7 = (ULONG)VirtualDrs.Dr7;
                }
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                NOTHING;
            }
        }

        return Status;
    }
#endif

    // Call the original function now, since querying ThreadHideFromDebugger may fail with STATUS_INVALID_INFO_CLASS (if we are on XP/2003)
    NTSTATUS Status = Undocumented::NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength);

    if(NT_SUCCESS(Status) &&
            ThreadInformationClass == ThreadHideFromDebugger)
    {
        PETHREAD Thread = nullptr;
        NTSTATUS ReferenceStatus = ObReferenceObjectByHandle(
                                       ThreadHandle,
                                       0,
                                       *PsThreadType,
                                       ExGetPreviousMode(),
                                       (PVOID*)&Thread,
                                       nullptr);
        if(NT_SUCCESS(ReferenceStatus))
        {
            const bool VirtuallyHidden = HasVirtualThreadHide(Thread);
            ObDereferenceObject(Thread);

            if(VirtuallyHidden)
            {
                __try
                {
                    BACKUP_RETURNLENGTH();
                    ProbeForWrite(ThreadInformation, sizeof(BOOLEAN), 1);
                    Log("NtQueryInformationThread(ThreadHideFromDebugger) by %d\r\n", pid);
                    *(BOOLEAN*)ThreadInformation = TRUE;
                    RESTORE_RETURNLENGTH();
                }
                __except(EXCEPTION_EXECUTE_HANDLER)
                {
                    Status = GetExceptionCode();
                }
            }
        }
    }

    return Status;
}

static NTSTATUS NTAPI HookNtSetInformationThread(
    IN HANDLE ThreadHandle,
    IN THREADINFOCLASS ThreadInformationClass,
    IN PVOID ThreadInformation,
    IN ULONG ThreadInformationLength)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtSetInformationThread(
                   ThreadHandle,
                   ThreadInformationClass,
                   ThreadInformation,
                   ThreadInformationLength);

    const ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();

    //Bug found by Aguila, thanks!
    if(ThreadInformationClass == ThreadHideFromDebugger && !ThreadInformationLength)
    {
        if(Hider::IsHidden(pid, HideThreadHideFromDebugger) &&
                Hider::IsHidden(Misc::GetProcessIDFromThreadHandle(ThreadHandle), HideThreadHideFromDebugger))
        {
            Log("NtSetInformationThread(ThreadHideFromDebugger) by %d\r\n", pid);
            PETHREAD Thread;
            NTSTATUS status = ObReferenceObjectByHandle(ThreadHandle,
                              THREAD_SET_INFORMATION,
                              *PsThreadType,
                              ExGetPreviousMode(),
                              (PVOID*)&Thread,
                              NULL);
            if(NT_SUCCESS(status))
            {
                // Never fall back to the real set operation: the flag is
                // one-way and would hide this thread from the debugger.
                Hooks::RegisterVirtualThreadHide(Thread);
                ObDereferenceObject(Thread);
            }
            return status;
        }
    }
    // ThreadWow64Context returns STATUS_INVALID_INFO_CLASS on x86, and STATUS_INVALID_PARAMETER if PreviousMode is kernel
#ifdef _WIN64
    else if(ThreadInformationClass == ThreadWow64Context &&
            ThreadInformation != nullptr &&
            ThreadInformationLength == sizeof(WOW64_CONTEXT) &&
            Hider::IsHidden(pid, HideNtSetContextThread) &&
            Hider::IsHidden(Misc::GetProcessIDFromThreadHandle(ThreadHandle), HideNtSetContextThread))
    {
        PWOW64_CONTEXT Wow64Context = (PWOW64_CONTEXT)ThreadInformation;
        if(((ULONG_PTR)Wow64Context & (TYPE_ALIGNMENT(WOW64_CONTEXT) - 1)) != 0)
            return Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);

        ULONG OriginalContextFlags = 0;
        __try
        {
            ProbeForRead(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
            OriginalContextFlags = Wow64Context->ContextFlags;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            return Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
        }

        if((OriginalContextFlags & 0x10) == 0)
            return Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);

        Log("NtSetContextThread by %d\r\n", pid);

        PVOID UserAllocation = nullptr;
        PVOID CopiedContext = nullptr;
        NTSTATUS CopyStatus = STATUS_UNSUCCESSFUL;
        const STRIPPED_CONTEXT_COPY_RESULT CopyResult =
            AllocateStrippedContextCopy(Wow64Context,
                                        sizeof(WOW64_CONTEXT),
                                        FIELD_OFFSET(WOW64_CONTEXT, ContextFlags),
                                        OriginalContextFlags,
                                        &UserAllocation,
                                        &CopiedContext,
                                        &CopyStatus);
        if(CopyResult == StrippedContextCopyPassthrough)
            return Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
        if(CopyResult == StrippedContextCopyFaulted)
            return CopyStatus;
        if(CopyResult == StrippedContextCopySucceeded)
        {
            VIRTUAL_DEBUG_REGISTERS CapturedDrs = {};
            bool CapturedActive = false;
            bool CapturedValid = false;
            __try
            {
                CapturedActive = SanitizeWow64DebugRegisters((PWOW64_CONTEXT)CopiedContext, &CapturedDrs);
                CapturedValid = true;
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                CapturedValid = false;
            }

            const NTSTATUS Status = Undocumented::NtSetInformationThread(
                                        ThreadHandle,
                                        ThreadInformationClass,
                                        CopiedContext,
                                        ThreadInformationLength);
            SIZE_T RegionSize = 0;
            ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
            if(NT_SUCCESS(Status) && CapturedValid)
                RecordVirtualDebugRegistersForHandle(ThreadHandle, &CapturedDrs, CapturedActive);
            return Status;
        }

        VIRTUAL_DEBUG_REGISTERS CapturedDrs = {};
        bool CapturedActive = false;
        bool CapturedValid = false;
        bool ContextFlagsModified = false;
        __try
        {
            ProbeForWrite(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
            ProbeForRead(Wow64Context, sizeof(WOW64_CONTEXT), 1);
            CapturedActive = SanitizeWow64DebugRegisters(Wow64Context, &CapturedDrs);
            CapturedValid = true;
            Wow64Context->ContextFlags = OriginalContextFlags & ~0x10;
            ContextFlagsModified = true;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            return STATUS_ACCESS_DENIED;
        }

        const NTSTATUS Status = Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);

        if(ContextFlagsModified)
        {
            __try
            {
                ProbeForWrite(&Wow64Context->ContextFlags, sizeof(ULONG), 1);
                Wow64Context->ContextFlags = OriginalContextFlags;
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                NOTHING;
            }
        }

        if(NT_SUCCESS(Status) && CapturedValid)
            RecordVirtualDebugRegistersForHandle(ThreadHandle, &CapturedDrs, CapturedActive);

        return Status;
    }
#endif

    return Undocumented::NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength);
}

static bool ShouldRaiseHandleCloseExceptions()
{
    // Native Windows raises invalid/protected handle close exceptions even
    // without a debugger when ProcessHandleTracing or strict handle checks are
    // active. Preserve that contract so handle-tracing probes still observe
    // the expected exception.
    ULONG_PTR TraceQuery[2] = {};
    NTSTATUS Status = Undocumented::ZwQueryInformationProcess(
                          NtCurrentProcess(),
                          ProcessHandleTracing,
                          TraceQuery,
                          sizeof(TraceQuery),
                          nullptr);
    if(Status != STATUS_INVALID_PARAMETER && Status != STATUS_INVALID_INFO_CLASS)
        return true;

    struct PROCESS_MITIGATION_STRICT_HANDLE_CHECK_LOCAL
    {
        ULONG Policy;
        ULONG Flags;
    };
    PROCESS_MITIGATION_STRICT_HANDLE_CHECK_LOCAL PolicyInfo = { 3, 0 }; // ProcessStrictHandleCheckPolicy
    Status = Undocumented::ZwQueryInformationProcess(
                 NtCurrentProcess(),
                 ProcessMitigationPolicy,
                 &PolicyInfo,
                 sizeof(PolicyInfo),
                 nullptr);
    if(NT_SUCCESS(Status) && (PolicyInfo.Flags & 0x1) != 0)
        return true;

    return false;
}

static NTSTATUS NTAPI HookNtClose(
    IN HANDLE Handle)
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    if(PreviousMode == KernelMode)
        return ObCloseHandle(Handle, KernelMode);
    if(Hider::IsHidden(pid, HideNtClose) &&
            PsGetProcessDebugPort(PsGetCurrentProcess()) != nullptr)
    {
        KeWaitForSingleObject(&gDebugPortMutex, Executive, KernelMode, FALSE, nullptr);

        // Check if this is a valid handle without raising exceptions
        BOOLEAN AuditOnClose;
        NTSTATUS ObStatus = ObQueryObjectAuditingByHandle(Handle, &AuditOnClose);

        NTSTATUS Status;
        if(ObStatus != STATUS_INVALID_HANDLE)  // Don't change the return path for any status except this one
        {
            OBJECT_HANDLE_INFORMATION HandleInfo = { 0 };
            PVOID Object = nullptr;
            ObStatus = ObReferenceObjectByHandle(Handle,
                                                 0,
                                                 nullptr,
                                                 PreviousMode,
                                                 &Object,
                                                 &HandleInfo);
            if(Object != nullptr)
                ObDereferenceObject(Object);

            if(NT_SUCCESS(ObStatus) &&
                    (HandleInfo.HandleAttributes & OBJ_PROTECT_CLOSE) &&
                    !ShouldRaiseHandleCloseExceptions())
            {
                // Return STATUS_HANDLE_NOT_CLOSABLE instead of raising an exception
                Log("NtClose(0x%p) (protected handle) by %d\r\n", Handle, pid);
                Status = STATUS_HANDLE_NOT_CLOSABLE;
            }
            else
            {
                Status = ObCloseHandle(Handle, PreviousMode);
            }
        }
        else if(ShouldRaiseHandleCloseExceptions())
        {
            Status = ObCloseHandle(Handle, PreviousMode);
        }
        else
        {
            Log("NtClose(0x%p) by %d\r\n", Handle, pid);
            Status = STATUS_INVALID_HANDLE;
        }

        KeReleaseMutex(&gDebugPortMutex, FALSE);

        return Status;
    }
    return ObCloseHandle(Handle, PreviousMode);
}

static NTSTATUS NTAPI HookNtDuplicateObject(
    IN HANDLE SourceProcessHandle,
    IN HANDLE SourceHandle,
    IN HANDLE TargetProcessHandle,
    OUT PHANDLE TargetHandle,
    IN ACCESS_MASK DesiredAccess OPTIONAL,
    IN ULONG HandleAttributes,
    IN ULONG Options)
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    if(PreviousMode == KernelMode)
        return Undocumented::NtDuplicateObject(
                   SourceProcessHandle,
                   SourceHandle,
                   TargetProcessHandle,
                   TargetHandle,
                   DesiredAccess,
                   HandleAttributes,
                   Options);
    if(Hider::IsHidden(pid, HideNtClose) && (Options & DUPLICATE_CLOSE_SOURCE))
    {
        PEPROCESS SourceProcess = nullptr;
        BOOLEAN Attached = FALSE;
        KAPC_STATE ApcState;
        bool SourceLookupReady = false;

        if(SourceProcessHandle == NtCurrentProcess())
        {
            SourceProcess = PsGetCurrentProcess();
            ObReferenceObject(SourceProcess);
            SourceLookupReady = true;
        }
        else
        {
            NTSTATUS RefStatus = ObReferenceObjectByHandle(
                                     SourceProcessHandle,
                                     PROCESS_DUP_HANDLE,
                                     *PsProcessType,
                                     PreviousMode,
                                     (PVOID*)&SourceProcess,
                                     nullptr);
            if(NT_SUCCESS(RefStatus))
            {
                if(SourceProcess != PsGetCurrentProcess())
                {
                    KeStackAttachProcess(SourceProcess, &ApcState);
                    Attached = TRUE;
                }
                SourceLookupReady = true;
            }
        }

        if(SourceLookupReady)
        {
            const bool SourceBeingDebugged = PsGetProcessDebugPort(SourceProcess) != nullptr;
            if(SourceBeingDebugged && !ShouldRaiseHandleCloseExceptions())
            {
                // Inspect SourceHandle in the source process's handle table.
                PVOID Object = nullptr;
                OBJECT_HANDLE_INFORMATION HandleInfo = { 0 };
                NTSTATUS Status = ObReferenceObjectByHandle(SourceHandle,
                                  0,
                                  nullptr,
                                  PreviousMode,
                                  &Object,
                                  &HandleInfo);

                if(NT_SUCCESS(Status))
                {
                    if(Object != nullptr)
                        ObDereferenceObject(Object);

                    if(HandleInfo.HandleAttributes & OBJ_PROTECT_CLOSE)
                    {
                        // Prevent a user mode exception from happening when ObDuplicateObject calls NtClose on the source handle.
                        // Why doesn't our NtClose hook catch this? Because the kernel uses its own RVAs instead of going through the SSDT
                        Options &= ~DUPLICATE_CLOSE_SOURCE;
                    }
                }
            }

            if(Attached)
                KeUnstackDetachProcess(&ApcState);
            ObDereferenceObject(SourceProcess);
        }
    }

    return Undocumented::NtDuplicateObject(SourceProcessHandle, SourceHandle, TargetProcessHandle, TargetHandle, DesiredAccess, HandleAttributes, Options);
}

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_LOCAL
{
    USHORT UniqueProcessId;
    USHORT CreatorBackTraceIndex;
    UCHAR ObjectTypeIndex;
    UCHAR HandleAttributes;
    USHORT HandleValue;
    PVOID Object;
    ULONG GrantedAccess;
};

struct SYSTEM_HANDLE_INFORMATION_LOCAL
{
    ULONG NumberOfHandles;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_LOCAL Handles[1];
};

struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL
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

struct SYSTEM_HANDLE_INFORMATION_EX_LOCAL
{
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL Handles[1];
};

template<typename InfoType, typename EntryType, typename CountType>
static NTSTATUS FilterDebugObjectHandles(
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength,
    PVOID DebugPort)
{
    __try
    {
        const SIZE_T HeaderSize = FIELD_OFFSET(InfoType, Handles);
        if(SystemInformationLength < HeaderSize)
            return STATUS_SUCCESS;

        ULONG TempReturnLength = 0;
        if(ARGUMENT_PRESENT(ReturnLength))
        {
            ProbeForRead(ReturnLength, sizeof(ULONG), 1);
            TempReturnLength = *ReturnLength;
        }

        InfoType* HandleInfo = (InfoType*)SystemInformation;
        const SIZE_T MaximumEntries =
            (SystemInformationLength - HeaderSize) / sizeof(EntryType);

        CountType NumberOfHandles = 0;
        if(!RangesOverlap(&HandleInfo->NumberOfHandles,
                          sizeof(HandleInfo->NumberOfHandles),
                          ReturnLength,
                          sizeof(ULONG)))
        {
            ProbeForRead(&HandleInfo->NumberOfHandles, sizeof(HandleInfo->NumberOfHandles), 1);
            NumberOfHandles = HandleInfo->NumberOfHandles;
        }
        else if(ARGUMENT_PRESENT(ReturnLength) &&
                TempReturnLength >= HeaderSize &&
                TempReturnLength <= SystemInformationLength)
        {
            NumberOfHandles = (CountType)((TempReturnLength - HeaderSize) / sizeof(EntryType));
        }

        if((SIZE_T)NumberOfHandles > MaximumEntries)
            return STATUS_SUCCESS;

        CountType WriteIndex = 0;
        for(CountType ReadIndex = 0; ReadIndex < NumberOfHandles; ReadIndex++)
        {
            const EntryType Entry = HandleInfo->Handles[ReadIndex];
            if(Entry.Object == DebugPort)
                continue;
            if(WriteIndex != ReadIndex)
                HandleInfo->Handles[WriteIndex] = Entry;
            WriteIndex++;
        }

        if(WriteIndex != NumberOfHandles)
        {
            RtlZeroMemory(
                &HandleInfo->Handles[WriteIndex],
                (SIZE_T)(NumberOfHandles - WriteIndex) * sizeof(EntryType));
            HandleInfo->NumberOfHandles = WriteIndex;
            if(ARGUMENT_PRESENT(ReturnLength))
            {
                ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                *ReturnLength = (ULONG)(HeaderSize + (SIZE_T)WriteIndex * sizeof(EntryType));
            }
        }
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return GetExceptionCode();
    }
    return STATUS_SUCCESS;
}

template<typename InfoType, typename EntryType, typename CountType>
static NTSTATUS QueryAndFilterDebugObjectHandlesKernel(
    SYSTEM_INFORMATION_CLASS SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength,
    PVOID DebugPort,
    bool* OutHandled)
{
    *OutHandled = false;
    const SIZE_T HeaderSize = FIELD_OFFSET(InfoType, Handles);
    constexpr ULONG MaximumBufferSize = 64 * 1024 * 1024;
    if(SystemInformation == nullptr ||
            SystemInformationLength < sizeof(InfoType) ||
            SystemInformationLength > MaximumBufferSize)
    {
        return STATUS_SUCCESS;
    }

    __try
    {
        ProbeForWrite(SystemInformation, SystemInformationLength, 1);
        if(ARGUMENT_PRESENT(ReturnLength))
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        *OutHandled = true;
        return GetExceptionCode();
    }

    // Preserve native caller authorization checks (such as ExIsRestrictedCaller
    // for low-integrity/AppContainer callers) before calling ZwQuerySystemInformation
    // with KernelMode previous mode. Passing sizeof(InfoType) triggers the
    // authorization check while avoiding a full unsanitized handle dump.
    const NTSTATUS AuthStatus = Undocumented::NtQuerySystemInformation(
                                    SystemInformationClass,
                                    SystemInformation,
                                    (ULONG)sizeof(InfoType),
                                    nullptr);
    if(!NT_SUCCESS(AuthStatus) && AuthStatus != STATUS_INFO_LENGTH_MISMATCH)
    {
        *OutHandled = true;
        return AuthStatus;
    }

    PVOID KernelBuffer = ExAllocatePoolWithTag(
                             PagedPool,
                             SystemInformationLength,
                             'hSyT');
    if(KernelBuffer == nullptr)
        return STATUS_SUCCESS;

    *OutHandled = true;
    __try
    {
        // Seed the kernel buffer from the caller's own output buffer so no
        // uninitialized paged-pool bytes are ever disclosed and untouched
        // struct/alignment padding bytes remain preserved verbatim.
        ProbeForRead(SystemInformation, SystemInformationLength, 1);
        RtlCopyMemory(KernelBuffer, SystemInformation, SystemInformationLength);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        ExFreePoolWithTag(KernelBuffer, 'hSyT');
        return GetExceptionCode();
    }

    ULONG KernelReturnLength = 0;
    NTSTATUS Status = Undocumented::ZwQuerySystemInformation(
                          SystemInformationClass,
                          KernelBuffer,
                          SystemInformationLength,
                          &KernelReturnLength);
    if(!NT_SUCCESS(Status))
    {
        ExFreePoolWithTag(KernelBuffer, 'hSyT');
        if(ARGUMENT_PRESENT(ReturnLength) && Status == STATUS_INFO_LENGTH_MISMATCH)
        {
            __try
            {
                ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                *ReturnLength = KernelReturnLength;
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                return GetExceptionCode();
            }
        }
        return Status;
    }

    InfoType* HandleInfo = (InfoType*)KernelBuffer;
    const SIZE_T MaximumEntries =
        (SystemInformationLength - HeaderSize) / sizeof(EntryType);
    const CountType NumberOfHandles = HandleInfo->NumberOfHandles;
    if((SIZE_T)NumberOfHandles <= MaximumEntries)
    {
        CountType WriteIndex = 0;
        for(CountType ReadIndex = 0; ReadIndex < NumberOfHandles; ReadIndex++)
        {
            const EntryType Entry = HandleInfo->Handles[ReadIndex];
            if(Entry.Object == DebugPort)
                continue;
            if(WriteIndex != ReadIndex)
                HandleInfo->Handles[WriteIndex] = Entry;
            WriteIndex++;
        }

        if(WriteIndex != NumberOfHandles)
        {
            RtlZeroMemory(
                &HandleInfo->Handles[WriteIndex],
                (SIZE_T)(NumberOfHandles - WriteIndex) * sizeof(EntryType));
            HandleInfo->NumberOfHandles = WriteIndex;
            KernelReturnLength = (ULONG)(HeaderSize + (SIZE_T)WriteIndex * sizeof(EntryType));
        }
    }

    const SIZE_T CopyLength =
        (KernelReturnLength != 0 && KernelReturnLength <= SystemInformationLength)
        ? KernelReturnLength
        : SystemInformationLength;
    __try
    {
        ProbeForWrite(SystemInformation, CopyLength, 1);
        if(ARGUMENT_PRESENT(ReturnLength))
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);

        RtlCopyMemory(SystemInformation, KernelBuffer, CopyLength);
        if(ARGUMENT_PRESENT(ReturnLength))
            *ReturnLength = KernelReturnLength;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = GetExceptionCode();
    }

    ExFreePoolWithTag(KernelBuffer, 'hSyT');
    return Status;
}

static NTSTATUS NTAPI HookNtQuerySystemInformation(
    IN SYSTEM_INFORMATION_CLASS SystemInformationClass,
    OUT PVOID SystemInformation,
    IN ULONG SystemInformationLength,
    OUT PULONG ReturnLength OPTIONAL)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtQuerySystemInformation(
                   SystemInformationClass,
                   SystemInformation,
                   SystemInformationLength,
                   ReturnLength);

    const ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();

    // Handle fixed-size kernel debugger queries via a kernel stack buffer so
    // real KdDebuggerEnabled state never transiently appears in user memory.
    if(SystemInformation != nullptr &&
            Hider::IsHidden(pid, HideSystemDebuggerInformation))
    {
        ULONG ExpectedLength = 0;
        UCHAR Sanitized[4] = {};
        const char* LogName = nullptr;
        if(SystemInformationClass == SystemKernelDebuggerInformation &&
                SystemInformationLength == 2)
        {
            ExpectedLength = 2;
            Sanitized[0] = FALSE; // DebuggerEnabled
            Sanitized[1] = TRUE;  // DebuggerNotPresent
            LogName = "SystemKernelDebuggerInformation";
        }
        else if(SystemInformationClass == SystemKernelDebuggerInformationEx &&
                SystemInformationLength == 3)
        {
            ExpectedLength = 3;
            Sanitized[0] = FALSE; // DebuggerAllowed
            Sanitized[1] = FALSE; // DebuggerEnabled
            Sanitized[2] = FALSE; // DebuggerPresent
            LogName = "SystemKernelDebuggerInformationEx";
        }
        else if(SystemInformationClass == SystemKernelDebuggerFlags &&
                SystemInformationLength == sizeof(UCHAR))
        {
            ExpectedLength = sizeof(UCHAR);
            Sanitized[0] = 0;
            LogName = "SystemKernelDebuggerFlags";
        }

        if(ExpectedLength != 0)
        {
            UCHAR KernelScratch[4] = {};
            ULONG KernelReturnLength = 0;
            const NTSTATUS QueryStatus = Undocumented::ZwQuerySystemInformation(
                                             SystemInformationClass,
                                             KernelScratch,
                                             ExpectedLength,
                                             &KernelReturnLength);
            if(NT_SUCCESS(QueryStatus))
            {
                Log("%s by %d\r\n", LogName, pid);
                __try
                {
                    ProbeForWrite(SystemInformation, ExpectedLength, 1);
                    if(ARGUMENT_PRESENT(ReturnLength))
                        ProbeForWrite(ReturnLength, sizeof(ULONG), 1);

                    RtlCopyMemory(SystemInformation, Sanitized, ExpectedLength);
                    if(ARGUMENT_PRESENT(ReturnLength))
                        *ReturnLength = KernelReturnLength;
                }
                __except(EXCEPTION_EXECUTE_HANDLER)
                {
                    return GetExceptionCode();
                }
                return QueryStatus;
            }
        }
    }

    // Filter DebugObject handles in a kernel pool buffer so debugger handles
    // never transiently appear in user memory (eliminating TOCTOU races).
    if(SystemInformation != nullptr &&
            (SystemInformationClass == SystemHandleInformation ||
             SystemInformationClass == SystemExtendedHandleInformation) &&
            Hider::IsHidden(pid, HideDebugObject))
    {
        PVOID DebugPort = PsGetProcessDebugPort(PsGetCurrentProcess());
        if(DebugPort != nullptr)
        {
            bool Handled = false;
            NTSTATUS Status = STATUS_SUCCESS;
            if(SystemInformationClass == SystemHandleInformation)
            {
                Status = QueryAndFilterDebugObjectHandlesKernel<
                             SYSTEM_HANDLE_INFORMATION_LOCAL,
                             SYSTEM_HANDLE_TABLE_ENTRY_INFO_LOCAL,
                             ULONG>(
                             SystemInformationClass,
                             SystemInformation,
                             SystemInformationLength,
                             ReturnLength,
                             DebugPort,
                             &Handled);
            }
            else
            {
                Status = QueryAndFilterDebugObjectHandlesKernel<
                             SYSTEM_HANDLE_INFORMATION_EX_LOCAL,
                             SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL,
                             ULONG_PTR>(
                             SystemInformationClass,
                             SystemInformation,
                             SystemInformationLength,
                             ReturnLength,
                             DebugPort,
                             &Handled);
            }
            if(Handled)
                return Status;
        }
    }

    NTSTATUS ret = Undocumented::NtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength);
    if(NT_SUCCESS(ret))
    {
        if(SystemInformationClass == SystemKernelDebuggingAllowed)
        {
            if(Hider::IsHidden(pid, HideSystemDebuggerInformation))
            {
                Log("SystemKernelDebuggingAllowed by %d\r\n", pid);
                // Native status on Windows 10/11 when kernel debugging is not allowed.
                return (NTSTATUS)0xC0430002L;
            }
            return ret;
        }

        if(!SystemInformation)
            return ret;

        switch (SystemInformationClass)
        {
        case SystemHandleInformation:
        {
            if(Hider::IsHidden(pid, HideDebugObject))
            {
                PVOID DebugPort = PsGetProcessDebugPort(PsGetCurrentProcess());
                if(DebugPort != nullptr)
                {
                    const NTSTATUS FilterStatus =
                        FilterDebugObjectHandles<
                            SYSTEM_HANDLE_INFORMATION_LOCAL,
                            SYSTEM_HANDLE_TABLE_ENTRY_INFO_LOCAL,
                            ULONG>(
                            SystemInformation,
                            SystemInformationLength,
                            ReturnLength,
                            DebugPort);
                    if(!NT_SUCCESS(FilterStatus))
                        ret = FilterStatus;
                }
            }
            break;
        }
        case SystemExtendedHandleInformation:
        {
            if(Hider::IsHidden(pid, HideDebugObject))
            {
                PVOID DebugPort = PsGetProcessDebugPort(PsGetCurrentProcess());
                if(DebugPort != nullptr)
                {
                    const NTSTATUS FilterStatus =
                        FilterDebugObjectHandles<
                            SYSTEM_HANDLE_INFORMATION_EX_LOCAL,
                            SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL,
                            ULONG_PTR>(
                            SystemInformation,
                            SystemInformationLength,
                            ReturnLength,
                            DebugPort);
                    if(!NT_SUCCESS(FilterStatus))
                        ret = FilterStatus;
                }
            }
            break;
        }
        case SystemKernelDebuggerInformation:
        {
            if (Hider::IsHidden(pid, HideSystemDebuggerInformation))
            {
                Log("SystemKernelDebuggerInformation by %d\r\n", pid);
                typedef struct _SYSTEM_KERNEL_DEBUGGER_INFORMATION
                {
                    BOOLEAN DebuggerEnabled;
                    BOOLEAN DebuggerNotPresent;
                } SYSTEM_KERNEL_DEBUGGER_INFORMATION, * PSYSTEM_KERNEL_DEBUGGER_INFORMATION;
                SYSTEM_KERNEL_DEBUGGER_INFORMATION* DebuggerInfo = (SYSTEM_KERNEL_DEBUGGER_INFORMATION*)SystemInformation;
                __try
                {
                    BACKUP_RETURNLENGTH();

                    DebuggerInfo->DebuggerEnabled = false;
                    DebuggerInfo->DebuggerNotPresent = true;

                    RESTORE_RETURNLENGTH();
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    ret = GetExceptionCode();
                }
            }
            break;
        }
        case SystemKernelDebuggerInformationEx:
        {
            if (Hider::IsHidden(pid, HideSystemDebuggerInformation))
            {
                Log("SystemKernelDebuggerInformationEx by %d\r\n", pid);
                typedef struct _SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX
                {
                    BOOLEAN DebuggerAllowed;
                    BOOLEAN DebuggerEnabled;
                    BOOLEAN DebuggerPresent;
                } SYSTEM_KERNEL_DEBUGGER_INFORMATION_EX, * PSYSTEM_KERNEL_DEBUGGER_INFORMATION_EX;
                PSYSTEM_KERNEL_DEBUGGER_INFORMATION_EX DebuggerInfo = (PSYSTEM_KERNEL_DEBUGGER_INFORMATION_EX)SystemInformation;
                __try
                {
                    BACKUP_RETURNLENGTH();

                    DebuggerInfo->DebuggerAllowed = false;
                    DebuggerInfo->DebuggerEnabled = false;
                    DebuggerInfo->DebuggerPresent = false;

                    RESTORE_RETURNLENGTH();
                }
                __except (EXCEPTION_EXECUTE_HANDLER)
                {
                    ret = GetExceptionCode();
                }
            }
            break;
        }
        case SystemKernelDebuggerFlags:
        {
            if(SystemInformationLength >= sizeof(UCHAR) &&
                    Hider::IsHidden(pid, HideSystemDebuggerInformation))
            {
                Log("SystemKernelDebuggerFlags by %d\r\n", pid);
                __try
                {
                    BACKUP_RETURNLENGTH();

                    ProbeForWrite(SystemInformation, sizeof(UCHAR), 1);
                    *(PUCHAR)SystemInformation = 0;

                    RESTORE_RETURNLENGTH();
                }
                __except(EXCEPTION_EXECUTE_HANDLER)
                {
                    ret = GetExceptionCode();
                }
            }
            break;
        }
        default:
            break;
        }
    }
    return ret;
}

struct DEBUG_OBJECT_CONTRIBUTION
{
    ULONG Objects;
    ULONG Handles;
};

static bool QueryDebugObjectContribution(DEBUG_OBJECT_CONTRIBUTION* Contribution)
{
    Contribution->Objects = 0;
    Contribution->Handles = 0;

    // The process has one active debug-port object at most. Do not query
    // ProcessDebugObjectHandle here: repeatedly opening that handle can retain
    // references to the DebugObject after both debugger and debuggee exit.
    PVOID DebugPort = PsGetProcessDebugPort(PsGetCurrentProcess());
    if(DebugPort == nullptr)
        return false;

    // Start above the fixed header size so the first query either succeeds or
    // returns the real required snapshot size rather than only the header size.
    constexpr ULONG InitialBufferSize = 64 * 1024;
    constexpr ULONG MinimumSlack = 64 * 1024;
    constexpr ULONG MaximumBufferSize = 64 * 1024 * 1024;

    ULONG BufferSize = InitialBufferSize;
    for(ULONG Attempt = 0; Attempt < 6; Attempt++)
    {
        if(BufferSize > MaximumBufferSize)
            return false;

        SYSTEM_HANDLE_INFORMATION_EX_LOCAL* HandleInformation =
            (SYSTEM_HANDLE_INFORMATION_EX_LOCAL*)ExAllocatePoolWithTag(
                PagedPool,
                BufferSize,
                'hDbT');
        if(HandleInformation == nullptr)
            return false;

        ULONG RequiredSize = 0;
        NTSTATUS Status = Undocumented::ZwQuerySystemInformation(
                              SystemExtendedHandleInformation,
                              HandleInformation,
                              BufferSize,
                              &RequiredSize);
        if(Status == STATUS_INFO_LENGTH_MISMATCH)
        {
            ExFreePoolWithTag(HandleInformation, 'hDbT');
            if(RequiredSize > BufferSize)
            {
                if(RequiredSize > MaximumBufferSize)
                    return false;
                const ULONG Slack = (RequiredSize / 8) > MinimumSlack
                                    ? (RequiredSize / 8)
                                    : MinimumSlack;
                BufferSize = (MaximumBufferSize - RequiredSize < Slack)
                             ? MaximumBufferSize
                             : RequiredSize + Slack;
            }
            else
            {
                if(BufferSize >= MaximumBufferSize)
                    return false;
                BufferSize = (BufferSize > MaximumBufferSize / 2)
                             ? MaximumBufferSize
                             : BufferSize * 2;
            }
            continue;
        }
        if(!NT_SUCCESS(Status))
        {
            ExFreePoolWithTag(HandleInformation, 'hDbT');
            return false;
        }

        const SIZE_T HeaderSize = FIELD_OFFSET(SYSTEM_HANDLE_INFORMATION_EX_LOCAL, Handles);
        const ULONG_PTR MaximumEntries =
            BufferSize >= HeaderSize
            ? (BufferSize - HeaderSize) / sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX_LOCAL)
            : 0;
        if(HandleInformation->NumberOfHandles > MaximumEntries)
        {
            ExFreePoolWithTag(HandleInformation, 'hDbT');
            return false;
        }

        Contribution->Objects = 1;
        for(ULONG_PTR i = 0; i < HandleInformation->NumberOfHandles; i++)
        {
            if(HandleInformation->Handles[i].Object == DebugPort &&
                    Contribution->Handles != MAXULONG)
            {
                Contribution->Handles++;
            }
        }

        ExFreePoolWithTag(HandleInformation, 'hDbT');
        return true;
    }

    return false;
}

static void RemoveDebugObjectContribution(
    OBJECT_TYPE_INFORMATION* TypeInformation,
    const DEBUG_OBJECT_CONTRIBUTION* Contribution)
{
    TypeInformation->TotalNumberOfObjects =
        TypeInformation->TotalNumberOfObjects > Contribution->Objects
        ? TypeInformation->TotalNumberOfObjects - Contribution->Objects
        : 0;
    TypeInformation->TotalNumberOfHandles =
        TypeInformation->TotalNumberOfHandles > Contribution->Handles
        ? TypeInformation->TotalNumberOfHandles - Contribution->Handles
        : 0;
    TypeInformation->HighWaterNumberOfObjects =
        TypeInformation->HighWaterNumberOfObjects > Contribution->Objects
        ? TypeInformation->HighWaterNumberOfObjects - Contribution->Objects
        : 0;
    if(TypeInformation->HighWaterNumberOfObjects < TypeInformation->TotalNumberOfObjects)
        TypeInformation->HighWaterNumberOfObjects = TypeInformation->TotalNumberOfObjects;
    TypeInformation->HighWaterNumberOfHandles =
        TypeInformation->HighWaterNumberOfHandles > Contribution->Handles
        ? TypeInformation->HighWaterNumberOfHandles - Contribution->Handles
        : 0;
    if(TypeInformation->HighWaterNumberOfHandles < TypeInformation->TotalNumberOfHandles)
        TypeInformation->HighWaterNumberOfHandles = TypeInformation->TotalNumberOfHandles;
}

static NTSTATUS QueryObjectDebugFilteredKernel(
    IN HANDLE Handle OPTIONAL,
    IN OBJECT_INFORMATION_CLASS ObjectInformationClass,
    OUT PVOID ObjectInformation,
    IN ULONG ObjectInformationLength,
    OUT PULONG ReturnLength OPTIONAL,
    IN ULONG Pid,
    OUT bool* OutHandled)
{
    *OutHandled = false;
    constexpr ULONG MaximumKernelCopySize = 16 * 1024 * 1024;
    const ULONG MinimumLength =
        (ObjectInformationClass == ObjectTypeInformation)
        ? (ULONG)sizeof(OBJECT_TYPE_INFORMATION)
        : (ULONG)sizeof(OBJECT_ALL_INFORMATION);
    if(ObjectInformation == nullptr ||
            ObjectInformationLength < MinimumLength ||
            ObjectInformationLength > MaximumKernelCopySize ||
            ((ULONG_PTR)ObjectInformation & (sizeof(void*) - 1)) != 0)
    {
        return STATUS_SUCCESS;
    }

    __try
    {
        ProbeForWrite(ObjectInformation, ObjectInformationLength, sizeof(ULONG));
        if(ARGUMENT_PRESENT(ReturnLength))
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        *OutHandled = true;
        return GetExceptionCode();
    }

    HANDLE QueryHandle = nullptr;
    if(ObjectInformationClass == ObjectTypeInformation)
    {
        // Validate user-mode handle before calling ZwQueryObject (KernelMode).
        PVOID ReferencedObject = nullptr;
        const NTSTATUS RefStatus = ObReferenceObjectByHandle(
                                       Handle,
                                       0,
                                       nullptr,
                                       ExGetPreviousMode(),
                                       &ReferencedObject,
                                       nullptr);
        if(!NT_SUCCESS(RefStatus))
        {
            *OutHandled = true;
            return RefStatus;
        }
        ObDereferenceObject(ReferencedObject);
        QueryHandle = Handle;
    }

    PVOID KernelBuffer = ExAllocatePoolWithTag(
                             PagedPool,
                             ObjectInformationLength,
                             'qObT');
    if(KernelBuffer == nullptr)
        return STATUS_SUCCESS;

    *OutHandled = true;
    __try
    {
        // Seed the kernel buffer from the caller's own output buffer so no
        // uninitialized paged-pool bytes are ever disclosed and untouched
        // header/alignment gap bytes remain preserved verbatim.
        ProbeForRead(ObjectInformation, ObjectInformationLength, 1);
        RtlCopyMemory(KernelBuffer, ObjectInformation, ObjectInformationLength);
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        ExFreePoolWithTag(KernelBuffer, 'qObT');
        return GetExceptionCode();
    }

    ULONG KernelReturnLength = 0;
    NTSTATUS Status = ZwQueryObject(
                          QueryHandle,
                          ObjectInformationClass,
                          KernelBuffer,
                          ObjectInformationLength,
                          &KernelReturnLength);
    if(!NT_SUCCESS(Status))
    {
        ExFreePoolWithTag(KernelBuffer, 'qObT');
        if(ARGUMENT_PRESENT(ReturnLength) &&
                (Status == STATUS_INFO_LENGTH_MISMATCH ||
                 Status == STATUS_BUFFER_OVERFLOW ||
                 Status == STATUS_BUFFER_TOO_SMALL))
        {
            __try
            {
                ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                *ReturnLength = KernelReturnLength;
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                return GetExceptionCode();
            }
        }
        return Status;
    }

    const SIZE_T CopyLength =
        (KernelReturnLength != 0 && KernelReturnLength <= ObjectInformationLength)
        ? KernelReturnLength
        : ObjectInformationLength;
    const PUCHAR KernelStart = (PUCHAR)KernelBuffer;
    const PUCHAR KernelEnd = KernelStart + CopyLength;
    const PUCHAR UserStart = (PUCHAR)ObjectInformation;
    UNICODE_STRING DebugObject;
    RtlInitUnicodeString(&DebugObject, L"DebugObject");

    if(ObjectInformationClass == ObjectTypeInformation)
    {
        OBJECT_TYPE_INFORMATION* KernelType = (OBJECT_TYPE_INFORMATION*)KernelBuffer;
        const bool NameMatches =
            KernelType->TypeName.Buffer != nullptr &&
            (PUCHAR)KernelType->TypeName.Buffer >= KernelStart &&
            (PUCHAR)KernelType->TypeName.Buffer <= KernelEnd &&
            KernelType->TypeName.Length == DebugObject.Length &&
            (SIZE_T)(KernelEnd - (PUCHAR)KernelType->TypeName.Buffer) >= DebugObject.Length &&
            RtlCompareMemory(KernelType->TypeName.Buffer,
                             DebugObject.Buffer,
                             DebugObject.Length) == DebugObject.Length;
        if(NameMatches || IsDebugObjectTypeDescriptor(KernelType, nullptr, &gDebugObjectTypeSignature))
        {
            DEBUG_OBJECT_CONTRIBUTION Contribution;
            if(QueryDebugObjectContribution(&Contribution))
            {
                Log("DebugObject by %d\r\n", Pid);
                RemoveDebugObjectContribution(KernelType, &Contribution);
            }
        }

        if(KernelType->TypeName.Buffer != nullptr &&
                (PUCHAR)KernelType->TypeName.Buffer >= KernelStart &&
                (PUCHAR)KernelType->TypeName.Buffer < KernelEnd)
        {
            KernelType->TypeName.Buffer =
                (PWCH)(UserStart + ((PUCHAR)KernelType->TypeName.Buffer - KernelStart));
        }
    }
    else if(ObjectInformationClass == ObjectTypesInformation)
    {
        OBJECT_ALL_INFORMATION* AllInfo = (OBJECT_ALL_INFORMATION*)KernelBuffer;
        PUCHAR Location = (PUCHAR)AllInfo->ObjectTypeInformation;
        const ULONG TotalObjects = AllInfo->NumberOfObjects;
        for(ULONG i = 0; i < TotalObjects; i++)
        {
            if(Location < KernelStart ||
                    Location > KernelEnd ||
                    (SIZE_T)(KernelEnd - Location) < sizeof(OBJECT_TYPE_INFORMATION))
            {
                break;
            }

            OBJECT_TYPE_INFORMATION* Entry = (OBJECT_TYPE_INFORMATION*)Location;
            PUCHAR InlineTypeName = (PUCHAR)(Entry + 1);
            const bool NameMatches =
                Entry->TypeName.Buffer != nullptr &&
                (PUCHAR)Entry->TypeName.Buffer >= KernelStart &&
                (PUCHAR)Entry->TypeName.Buffer <= KernelEnd &&
                Entry->TypeName.Length == DebugObject.Length &&
                (SIZE_T)(KernelEnd - (PUCHAR)Entry->TypeName.Buffer) >= DebugObject.Length &&
                RtlCompareMemory(Entry->TypeName.Buffer,
                                 DebugObject.Buffer,
                                 DebugObject.Length) == DebugObject.Length;
            if(NameMatches || IsDebugObjectTypeDescriptor(Entry, nullptr, &gDebugObjectTypeSignature))
            {
                DEBUG_OBJECT_CONTRIBUTION Contribution;
                if(QueryDebugObjectContribution(&Contribution))
                {
                    Log("DebugObject by %d\r\n", Pid);
                    RemoveDebugObjectContribution(Entry, &Contribution);
                }
            }

            ULONG_PTR Next = 0;
            if(Entry->TypeName.Buffer != nullptr &&
                    (PUCHAR)Entry->TypeName.Buffer >= KernelStart &&
                    (PUCHAR)Entry->TypeName.Buffer <= KernelEnd &&
                    Entry->TypeName.MaximumLength <= (SIZE_T)(KernelEnd - (PUCHAR)Entry->TypeName.Buffer))
            {
                Next = (ULONG_PTR)Entry->TypeName.Buffer + Entry->TypeName.MaximumLength;
                Entry->TypeName.Buffer =
                    (PWCH)(UserStart + ((PUCHAR)Entry->TypeName.Buffer - KernelStart));
            }
            else if(InlineTypeName <= KernelEnd &&
                    Entry->TypeName.MaximumLength <= (SIZE_T)(KernelEnd - InlineTypeName))
            {
                Next = (ULONG_PTR)InlineTypeName + Entry->TypeName.MaximumLength;
            }
            else
            {
                break;
            }

            Next = (Next + sizeof(void*) - 1) & -(LONG_PTR)sizeof(void*);
            if(Next <= (ULONG_PTR)Location || Next > (ULONG_PTR)KernelEnd)
                break;
            Location = (PUCHAR)Next;
        }
    }

    __try
    {
        ProbeForWrite(ObjectInformation, CopyLength, 1);
        if(ARGUMENT_PRESENT(ReturnLength))
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);

        RtlCopyMemory(ObjectInformation, KernelBuffer, CopyLength);
        if(ARGUMENT_PRESENT(ReturnLength))
            *ReturnLength = KernelReturnLength;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = GetExceptionCode();
    }

    ExFreePoolWithTag(KernelBuffer, 'qObT');
    return Status;
}

static NTSTATUS NTAPI HookNtQueryObject(
    IN HANDLE Handle OPTIONAL,
    IN OBJECT_INFORMATION_CLASS ObjectInformationClass,
    OUT PVOID ObjectInformation OPTIONAL,
    IN ULONG ObjectInformationLength,
    OUT PULONG ReturnLength OPTIONAL)
{
    // ZwQueryObject calls made by this hook must reach the original service and
    // may write to kernel buffers. Hiding is only required for user-mode callers.
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength);

    const ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if(ObjectInformation != nullptr &&
            (ObjectInformationClass == ObjectTypeInformation ||
             ObjectInformationClass == ObjectTypesInformation) &&
            Hider::IsHidden(pid, HideDebugObject) &&
            PsGetProcessDebugPort(PsGetCurrentProcess()) != nullptr)
    {
        bool Handled = false;
        const NTSTATUS KernelStatus = QueryObjectDebugFilteredKernel(
                                          Handle,
                                          ObjectInformationClass,
                                          ObjectInformation,
                                          ObjectInformationLength,
                                          ReturnLength,
                                          pid,
                                          &Handled);
        if(Handled)
            return KernelStatus;
    }

    NTSTATUS ret = Undocumented::NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength);
    if(NT_SUCCESS(ret) && ObjectInformation)
    {
        UNICODE_STRING DebugObject;
        RtlInitUnicodeString(&DebugObject, L"DebugObject");
        if(ObjectInformationClass == ObjectTypeInformation &&
                Hider::IsHidden(pid, HideDebugObject) &&
                PsGetProcessDebugPort(PsGetCurrentProcess()) != nullptr)
        {
            __try
            {
                OBJECT_TYPE_INFORMATION* type = (OBJECT_TYPE_INFORMATION*)ObjectInformation;
                // Identify DebugObject before enumerating system handles so
                // unrelated handle queries stay O(1).
                if(IsDebugObjectTypeInformation(type,
                                                ObjectInformationLength,
                                                ReturnLength,
                                                &DebugObject,
                                                &gDebugObjectTypeSignature))
                {
                    DEBUG_OBJECT_CONTRIBUTION Contribution;
                    if(QueryDebugObjectContribution(&Contribution))
                    {
                        BACKUP_RETURNLENGTH();
                        Log("DebugObject by %d\r\n", pid);
                        RemoveDebugObjectContribution(type, &Contribution);
                        RESTORE_RETURNLENGTH();
                    }
                }
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                ret = GetExceptionCode();
            }
        }
        else if(ObjectInformationClass == ObjectTypesInformation &&
                Hider::IsHidden(pid, HideDebugObject) &&
                PsGetProcessDebugPort(PsGetCurrentProcess()) != nullptr)
        {
            //NCC Group Security Advisory
            __try
            {
                ULONG TempReturnLength = 0;
                if(ARGUMENT_PRESENT(ReturnLength))
                {
                    ProbeForRead(ReturnLength, sizeof(ULONG), 1);
                    TempReturnLength = *ReturnLength;
                }

                OBJECT_ALL_INFORMATION* pObjectAllInfo = (OBJECT_ALL_INFORMATION*)ObjectInformation;
                unsigned char* pObjInfoLocation = (unsigned char*)pObjectAllInfo->ObjectTypeInformation;
                SIZE_T ReturnedLength = ObjectInformationLength;
                if(ReturnLength != nullptr && TempReturnLength < ReturnedLength)
                    ReturnedLength = TempReturnLength;
                unsigned char* BufferEnd = (unsigned char*)ObjectInformation + ReturnedLength;
                if(BufferEnd >= (unsigned char*)ObjectInformation)
                {
                    // ReturnLength is the authoritative byte bound. Use the
                    // native object count too unless ReturnLength overwrote it.
                    const bool ObjectCountValid =
                        !RangesOverlap(&pObjectAllInfo->NumberOfObjects,
                                       sizeof(pObjectAllInfo->NumberOfObjects),
                                       ReturnLength,
                                       sizeof(ULONG));
                    const ULONG TotalObjects = pObjectAllInfo->NumberOfObjects;
                    ULONG ObjectsVisited = 0;
                    while(pObjInfoLocation <= BufferEnd &&
                            (SIZE_T)(BufferEnd - pObjInfoLocation) >= sizeof(OBJECT_TYPE_INFORMATION) &&
                            (!ObjectCountValid || ObjectsVisited < TotalObjects))
                    {
                        OBJECT_TYPE_INFORMATION* pObjectTypeInfo =
                            (OBJECT_TYPE_INFORMATION*)pObjInfoLocation;
                        ProbeForRead(pObjectTypeInfo, sizeof(OBJECT_TYPE_INFORMATION), 1);

                        unsigned char* InlineTypeName =
                            (unsigned char*)(pObjectTypeInfo + 1);
                        const bool DescriptorMatches =
                            IsDebugObjectTypeDescriptor(
                                pObjectTypeInfo,
                                ReturnLength,
                                &gDebugObjectTypeSignature);
                        const bool NameMatches =
                            (SIZE_T)(BufferEnd - InlineTypeName) >=
                                DebugObject.Length + sizeof(WCHAR) &&
                            !RangesOverlap(InlineTypeName,
                                           DebugObject.Length + sizeof(WCHAR),
                                           ReturnLength,
                                           sizeof(ULONG)) &&
                            RtlCompareMemory(InlineTypeName,
                                             DebugObject.Buffer,
                                             DebugObject.Length) == DebugObject.Length &&
                            *(WCHAR*)(InlineTypeName + DebugObject.Length) == L'\0';
                        if(DescriptorMatches || NameMatches)
                        {
                            DEBUG_OBJECT_CONTRIBUTION Contribution;
                            if(QueryDebugObjectContribution(&Contribution))
                            {
                                if(ARGUMENT_PRESENT(ReturnLength))
                                    ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
                                Log("DebugObject by %d\r\n", pid);
                                RemoveDebugObjectContribution(pObjectTypeInfo, &Contribution);
                                RESTORE_RETURNLENGTH();
                            }
                            break;
                        }

                        SIZE_T InlineAllocationLength = 0;
                        const USHORT MaximumLength = pObjectTypeInfo->TypeName.MaximumLength;
                        if(!RangesOverlap(&pObjectTypeInfo->TypeName.MaximumLength,
                                          sizeof(pObjectTypeInfo->TypeName.MaximumLength),
                                          ReturnLength,
                                          sizeof(ULONG)) &&
                                MaximumLength >= sizeof(WCHAR) &&
                                MaximumLength <= (SIZE_T)(BufferEnd - InlineTypeName))
                        {
                            InlineAllocationLength = MaximumLength;
                        }
                        else
                        {
                            WCHAR* Character = (WCHAR*)InlineTypeName;
                            while((SIZE_T)(BufferEnd - (unsigned char*)Character) >= sizeof(WCHAR) &&
                                    *Character != L'\0')
                            {
                                Character++;
                            }
                            if((SIZE_T)(BufferEnd - (unsigned char*)Character) < sizeof(WCHAR))
                                break;
                            InlineAllocationLength =
                                (SIZE_T)((unsigned char*)(Character + 1) - InlineTypeName);
                        }

                        ULONG_PTR Next = (ULONG_PTR)InlineTypeName + InlineAllocationLength;
                        Next = (Next + sizeof(void*) - 1) & -(LONG_PTR)sizeof(void*);
                        if(Next <= (ULONG_PTR)pObjInfoLocation || Next > (ULONG_PTR)BufferEnd)
                            break;
                        pObjInfoLocation = (unsigned char*)Next;
                        ObjectsVisited++;
                    }
                }
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                ret = GetExceptionCode();
            }
        }
    }
    return ret;
}

static NTSTATUS WriteFixedProcessQueryResult(
    IN HANDLE ProcessHandle,
    OUT PVOID ProcessInformation,
    IN ULONG OutputSize,
    OUT PULONG ReturnLength,
    IN const void* OutputData,
    IN NTSTATUS SuccessStatus)
{
    // Match native NtQueryInformationProcess validation order without invoking
    // the original service into user memory (eliminating TOCTOU races and
    // preventing DbgkOpenProcessDebugPort handle leaks):
    // 1. ProcessInformation 4-byte alignment and user-space range
    // 2. ReturnLength writeability probe
    // 3. Process handle access validation (PROCESS_QUERY_INFORMATION)
    // 4. ProcessInformation writeability probe and output writes
    if(((ULONG_PTR)ProcessInformation & (sizeof(ULONG) - 1)) != 0)
        return STATUS_DATATYPE_MISALIGNMENT;

    const ULONG_PTR OutputAddress = (ULONG_PTR)ProcessInformation;
    if(OutputAddress >= MmUserProbeAddress ||
            MmUserProbeAddress - OutputAddress < OutputSize)
    {
        return STATUS_ACCESS_VIOLATION;
    }

    if(ReturnLength != nullptr)
    {
        __try
        {
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            return GetExceptionCode();
        }
    }

    PEPROCESS Process;
    NTSTATUS Status = ObReferenceObjectByHandle(ProcessHandle,
                      PROCESS_QUERY_INFORMATION,
                      *PsProcessType,
                      ExGetPreviousMode(),
                      (PVOID*)&Process,
                      nullptr);
    if(!NT_SUCCESS(Status))
        return Status;

    ObDereferenceObject(Process);

    __try
    {
        ProbeForWrite(ProcessInformation, OutputSize, 1);

        if(ReturnLength != nullptr)
            ProbeForWrite(ReturnLength, sizeof(ULONG), 1);

        RtlCopyMemory(ProcessInformation, OutputData, OutputSize);

        if(ReturnLength != nullptr)
            *ReturnLength = OutputSize;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return GetExceptionCode();
    }
    return SuccessStatus;
}

static NTSTATUS NTAPI HookNtQueryInformationProcess(
    IN HANDLE ProcessHandle,
    IN PROCESSINFOCLASS ProcessInformationClass,
    OUT PVOID ProcessInformation,
    IN ULONG ProcessInformationLength,
    OUT PULONG ReturnLength)
{
    // Internal ZwQueryInformationProcess calls use kernel buffers and must not
    // be filtered as anti-debug queries from the hidden process.
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);

    if(ProcessInformationClass == ProcessDebugObjectHandle &&
            ProcessInformationLength == sizeof(HANDLE))
    {
        const ULONG pid = Misc::GetProcessIDFromProcessHandle(ProcessHandle);
        if(Hider::IsHidden(pid, HideProcessDebugObjectHandle))
        {
            HANDLE NullDebugObject = nullptr;
            return WriteFixedProcessQueryResult(
                       ProcessHandle,
                       ProcessInformation,
                       sizeof(HANDLE),
                       ReturnLength,
                       &NullDebugObject,
                       STATUS_PORT_NOT_SET);
        }
    }
    else if(ProcessInformationClass == ProcessDebugFlags &&
            ProcessInformationLength == sizeof(ULONG))
    {
        const ULONG pid = Misc::GetProcessIDFromProcessHandle(ProcessHandle);
        if(Hider::IsHidden(pid, HideProcessDebugFlags))
        {
            Log("ProcessDebugFlags by %d\r\n", pid);
            ULONG DebugFlags = Hider::GetDebugFlags(pid);
            return WriteFixedProcessQueryResult(
                       ProcessHandle,
                       ProcessInformation,
                       sizeof(ULONG),
                       ReturnLength,
                       &DebugFlags,
                       STATUS_SUCCESS);
        }
    }
    else if(ProcessInformationClass == ProcessDebugPort &&
            ProcessInformationLength == sizeof(ULONG_PTR))
    {
        const ULONG pid = Misc::GetProcessIDFromProcessHandle(ProcessHandle);
        if(Hider::IsHidden(pid, HideProcessDebugPort))
        {
            Log("ProcessDebugPort by %d\r\n", pid);
            ULONG_PTR DebugPort = 0;
            return WriteFixedProcessQueryResult(
                       ProcessHandle,
                       ProcessInformation,
                       sizeof(ULONG_PTR),
                       ReturnLength,
                       &DebugPort,
                       STATUS_SUCCESS);
        }
    }

    return Undocumented::NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength);
}

static NTSTATUS NTAPI HookNtSetInformationProcess(
    IN HANDLE ProcessHandle,
    IN PROCESSINFOCLASS ProcessInformationClass,
    IN PVOID ProcessInformation,
    IN ULONG ProcessInformationLength)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtSetInformationProcess(
                   ProcessHandle,
                   ProcessInformationClass,
                   ProcessInformation,
                   ProcessInformationLength);

    ULONG DebugFlagsValue = 0;
    ULONG TargetPid = 0;
    bool TrackDebugFlags = false;
    if(ProcessInformationClass == ProcessDebugFlags &&
            ProcessInformation != nullptr &&
            ProcessInformationLength == sizeof(ULONG))
    {
        TargetPid = Misc::GetProcessIDFromProcessHandle(ProcessHandle);
        if(Hider::IsHidden(TargetPid, HideProcessDebugFlags))
        {
            __try
            {
                ProbeForRead(ProcessInformation, sizeof(ULONG), 1);
                DebugFlagsValue = *(PULONG)ProcessInformation;
                TrackDebugFlags = true;
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                TrackDebugFlags = false;
            }
        }
    }

    const NTSTATUS Status = Undocumented::NtSetInformationProcess(
                                ProcessHandle,
                                ProcessInformationClass,
                                ProcessInformation,
                                ProcessInformationLength);
    if(NT_SUCCESS(Status) && TrackDebugFlags)
        Hider::SetDebugFlags(TargetPid, DebugFlagsValue);
    return Status;
}

static NTSTATUS NTAPI HookNtGetContextThread(
    IN HANDLE ThreadHandle,
    IN OUT PCONTEXT Context)
{
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if(PreviousMode == KernelMode ||
            Context == nullptr ||
            !Hider::IsHidden(pid, HideNtGetContextThread) ||
            !Hider::IsHidden(Misc::GetProcessIDFromThreadHandle(ThreadHandle), HideNtGetContextThread))
    {
        return Undocumented::NtGetContextThread(ThreadHandle, Context);
    }

    if(((ULONG_PTR)Context & (TYPE_ALIGNMENT(CONTEXT) - 1)) != 0)
        return Undocumented::NtGetContextThread(ThreadHandle, Context);

    ULONG OriginalContextFlags = 0;
    __try
    {
        ProbeForRead(&Context->ContextFlags, sizeof(ULONG), 1);
        OriginalContextFlags = Context->ContextFlags;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return Undocumented::NtGetContextThread(ThreadHandle, Context);
    }

    if((OriginalContextFlags & 0x10) == 0)
        return Undocumented::NtGetContextThread(ThreadHandle, Context);

    Log("NtGetContextThread by %d\r\n", pid);

    PVOID UserAllocation = nullptr;
    PVOID CopiedContext = nullptr;
    PVOID CopySource = nullptr;
    PVOID CopiedBase = nullptr;
    SIZE_T CopyLength = 0;
    NTSTATUS CopyStatus = STATUS_UNSUCCESSFUL;
    const STRIPPED_CONTEXT_COPY_RESULT CopyResult =
        AllocateStrippedContextCopy(Context,
                                    sizeof(CONTEXT),
                                    FIELD_OFFSET(CONTEXT, ContextFlags),
                                    OriginalContextFlags,
                                    &UserAllocation,
                                    &CopiedContext,
                                    &CopyStatus,
                                    &CopySource,
                                    &CopiedBase,
                                    &CopyLength);
    if(CopyResult == StrippedContextCopyPassthrough)
        return Undocumented::NtGetContextThread(ThreadHandle, Context);
    if(CopyResult == StrippedContextCopyFaulted)
        return CopyStatus;
    if(CopyResult == StrippedContextCopySucceeded)
    {
        NTSTATUS Status = Undocumented::NtGetContextThread(ThreadHandle, (PCONTEXT)CopiedContext);
        if(NT_SUCCESS(Status))
        {
            VIRTUAL_DEBUG_REGISTERS VirtualDrs;
            QueryVirtualDebugRegistersForHandle(ThreadHandle, &VirtualDrs);
            __try
            {
                PCONTEXT OutContext = (PCONTEXT)CopiedContext;
                OutContext->ContextFlags = OriginalContextFlags;
#ifdef _WIN64
                OutContext->Dr0 = VirtualDrs.Dr0;
                OutContext->Dr1 = VirtualDrs.Dr1;
                OutContext->Dr2 = VirtualDrs.Dr2;
                OutContext->Dr3 = VirtualDrs.Dr3;
                OutContext->Dr6 = VirtualDrs.Dr6;
                OutContext->Dr7 = VirtualDrs.Dr7;
                OutContext->LastBranchToRip = 0;
                OutContext->LastBranchFromRip = 0;
                OutContext->LastExceptionToRip = 0;
                OutContext->LastExceptionFromRip = 0;
#else
                OutContext->Dr0 = (ULONG)VirtualDrs.Dr0;
                OutContext->Dr1 = (ULONG)VirtualDrs.Dr1;
                OutContext->Dr2 = (ULONG)VirtualDrs.Dr2;
                OutContext->Dr3 = (ULONG)VirtualDrs.Dr3;
                OutContext->Dr6 = (ULONG)VirtualDrs.Dr6;
                OutContext->Dr7 = (ULONG)VirtualDrs.Dr7;
#endif
                ProbeForWrite(CopySource, CopyLength, 1);
                RtlCopyMemory(CopySource, CopiedBase, CopyLength);
            }
            __except(EXCEPTION_EXECUTE_HANDLER)
            {
                Status = GetExceptionCode();
            }
        }
        SIZE_T RegionSize = 0;
        ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
        return Status;
    }

    bool ContextFlagsModified = false;
    __try
    {
        ProbeForWrite(&Context->ContextFlags, sizeof(ULONG), 1);
        Context->ContextFlags = OriginalContextFlags & ~0x10;
        ContextFlagsModified = true;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        ContextFlagsModified = false;
    }

    NTSTATUS ret = Undocumented::NtGetContextThread(ThreadHandle, Context);
    if(ContextFlagsModified)
    {
        __try
        {
            ProbeForWrite(&Context->ContextFlags, sizeof(ULONG), 1);
            Context->ContextFlags = OriginalContextFlags;

            // Failed queries must leave the caller's output untouched.
            // Native x64 NtGetContextThread(CONTEXT_DEBUG_REGISTERS) writes
            // Dr0..Dr3, Dr6, Dr7, and LastBranch/LastException RIP fields
            // while leaving DebugControl untouched.
            if(NT_SUCCESS(ret))
            {
                VIRTUAL_DEBUG_REGISTERS VirtualDrs;
                QueryVirtualDebugRegistersForHandle(ThreadHandle, &VirtualDrs);
#ifdef _WIN64
                Context->Dr0 = VirtualDrs.Dr0;
                Context->Dr1 = VirtualDrs.Dr1;
                Context->Dr2 = VirtualDrs.Dr2;
                Context->Dr3 = VirtualDrs.Dr3;
                Context->Dr6 = VirtualDrs.Dr6;
                Context->Dr7 = VirtualDrs.Dr7;
                Context->LastBranchToRip = 0;
                Context->LastBranchFromRip = 0;
                Context->LastExceptionToRip = 0;
                Context->LastExceptionFromRip = 0;
#else
                Context->Dr0 = (ULONG)VirtualDrs.Dr0;
                Context->Dr1 = (ULONG)VirtualDrs.Dr1;
                Context->Dr2 = (ULONG)VirtualDrs.Dr2;
                Context->Dr3 = (ULONG)VirtualDrs.Dr3;
                Context->Dr6 = (ULONG)VirtualDrs.Dr6;
                Context->Dr7 = (ULONG)VirtualDrs.Dr7;
#endif
            }
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
        }
    }
    return ret;
}

static NTSTATUS NTAPI HookNtSetContextThread(
    IN HANDLE ThreadHandle,
    IN PCONTEXT Context)
{
    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    KPROCESSOR_MODE PreviousMode = ExGetPreviousMode();
    if(PreviousMode == KernelMode ||
            Context == nullptr ||
            !Hider::IsHidden(pid, HideNtSetContextThread) ||
            !Hider::IsHidden(Misc::GetProcessIDFromThreadHandle(ThreadHandle), HideNtSetContextThread))
    {
        return Undocumented::NtSetContextThread(ThreadHandle, Context);
    }

    if(((ULONG_PTR)Context & (TYPE_ALIGNMENT(CONTEXT) - 1)) != 0)
        return Undocumented::NtSetContextThread(ThreadHandle, Context);

    ULONG OriginalContextFlags = 0;
    __try
    {
        ProbeForRead(&Context->ContextFlags, sizeof(ULONG), 1);
        OriginalContextFlags = Context->ContextFlags;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        return Undocumented::NtSetContextThread(ThreadHandle, Context);
    }

    if((OriginalContextFlags & 0x10) == 0)
        return Undocumented::NtSetContextThread(ThreadHandle, Context);

    //http://lifeinhex.com/dont-touch-this-writing-good-drivers-is-really-hard
    //http://lifeinhex.com/when-software-is-good-enough
    Log("NtSetContextThread by %d\r\n", pid);

    PVOID UserAllocation = nullptr;
    PVOID CopiedContext = nullptr;
    NTSTATUS CopyStatus = STATUS_UNSUCCESSFUL;
    const STRIPPED_CONTEXT_COPY_RESULT CopyResult =
        AllocateStrippedContextCopy(Context,
                                    sizeof(CONTEXT),
                                    FIELD_OFFSET(CONTEXT, ContextFlags),
                                    OriginalContextFlags,
                                    &UserAllocation,
                                    &CopiedContext,
                                    &CopyStatus);
    if(CopyResult == StrippedContextCopyPassthrough)
        return Undocumented::NtSetContextThread(ThreadHandle, Context);
    if(CopyResult == StrippedContextCopyFaulted)
        return CopyStatus;
    if(CopyResult == StrippedContextCopySucceeded)
    {
        VIRTUAL_DEBUG_REGISTERS CapturedDrs = {};
        bool CapturedActive = false;
        bool CapturedValid = false;
        __try
        {
            CapturedActive = SanitizeNativeDebugRegisters((PCONTEXT)CopiedContext, &CapturedDrs);
            CapturedValid = true;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
            CapturedValid = false;
        }

        const NTSTATUS Status = Undocumented::NtSetContextThread(ThreadHandle, (PCONTEXT)CopiedContext);
        SIZE_T RegionSize = 0;
        ZwFreeVirtualMemory(NtCurrentProcess(), &UserAllocation, &RegionSize, MEM_RELEASE);
        if(NT_SUCCESS(Status) && CapturedValid)
            RecordVirtualDebugRegistersForHandle(ThreadHandle, &CapturedDrs, CapturedActive);
        return Status;
    }

    VIRTUAL_DEBUG_REGISTERS CapturedDrs = {};
    bool CapturedActive = false;
    bool CapturedValid = false;
    bool ContextFlagsModified = false;
    __try
    {
        ProbeForWrite(&Context->ContextFlags, sizeof(ULONG), 1);
        ProbeForRead(Context, sizeof(CONTEXT), 1);
        CapturedActive = SanitizeNativeDebugRegisters(Context, &CapturedDrs);
        CapturedValid = true;
        Context->ContextFlags = OriginalContextFlags & ~0x10;
        ContextFlagsModified = true;
    }
    __except(EXCEPTION_EXECUTE_HANDLER)
    {
        // Fail closed rather than letting PAGE_READONLY clear hardware breakpoints.
        return STATUS_ACCESS_DENIED;
    }

    NTSTATUS ret = Undocumented::NtSetContextThread(ThreadHandle, Context);
    if(ContextFlagsModified)
    {
        __try
        {
            ProbeForWrite(&Context->ContextFlags, sizeof(ULONG), 1);
            Context->ContextFlags = OriginalContextFlags;
        }
        __except(EXCEPTION_EXECUTE_HANDLER)
        {
        }
    }
    if(NT_SUCCESS(ret) && CapturedValid)
        RecordVirtualDebugRegistersForHandle(ThreadHandle, &CapturedDrs, CapturedActive);
    return ret;
}

static NTSTATUS NTAPI HookNtSystemDebugControl(
    IN SYSDBG_COMMAND Command,
    IN PVOID InputBuffer,
    IN ULONG InputBufferLength,
    OUT PVOID OutputBuffer,
    IN ULONG OutputBufferLength,
    OUT PULONG ReturnLength)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtSystemDebugControl(
                   Command,
                   InputBuffer,
                   InputBufferLength,
                   OutputBuffer,
                   OutputBufferLength,
                   ReturnLength);

    ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if(Command != SysDbgGetTriageDump && Command != SysDbgGetLiveKernelDump &&
            Hider::IsHidden(pid, HideNtSystemDebugControl))
    {
        Log("NtSystemDebugControl by %d\r\n", pid);
        return STATUS_DEBUGGER_INACTIVE;
    }
    return Undocumented::NtSystemDebugControl(Command, InputBuffer, InputBufferLength, OutputBuffer, OutputBufferLength, ReturnLength);
}

static NTSTATUS NTAPI HookNtCreateThreadEx(
    OUT PHANDLE ThreadHandle,
    IN ACCESS_MASK DesiredAccess,
    IN POBJECT_ATTRIBUTES ObjectAttributes OPTIONAL,
    IN HANDLE ProcessHandle,
    IN PUSER_THREAD_START_ROUTINE StartRoutine,
    IN PVOID Argument OPTIONAL,
    IN ULONG CreateFlags,
    IN SIZE_T ZeroBits OPTIONAL,
    IN SIZE_T StackSize OPTIONAL,
    IN SIZE_T MaximumStackSize OPTIONAL,
    IN PPS_ATTRIBUTE_LIST AttributeList OPTIONAL)
{
    if(ExGetPreviousMode() == KernelMode)
        return Undocumented::NtCreateThreadEx(
                   ThreadHandle,
                   DesiredAccess,
                   ObjectAttributes,
                   ProcessHandle,
                   StartRoutine,
                   Argument,
                   CreateFlags,
                   ZeroBits,
                   StackSize,
                   MaximumStackSize,
                   AttributeList);

    const ULONG pid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    ULONG targetPid = 0;
    const bool VirtualizeThreadHide =
        (CreateFlags & THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER) != 0 &&
        Hider::IsHidden(pid, HideThreadHideFromDebugger) &&
        Hider::IsHidden((targetPid = Misc::GetProcessIDFromProcessHandle(ProcessHandle)), HideThreadHideFromDebugger);
    bool PendingRegistered = false;
    bool ForceSuspended = false;
    if(VirtualizeThreadHide)
    {
        CreateFlags &= ~THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER;
        // Register virtual state inside the thread-create callback before
        // PspInsertThread readies the thread, regardless of DesiredAccess.
        if(gThreadNotifyRegistered)
        {
            PendingRegistered = PushPendingThreadHide(
                                    PsGetCurrentThread(),
                                    (HANDLE)(ULONG_PTR)targetPid);
        }
        // Fall back to create-suspended when thread-notify registration is
        // unavailable and the caller's handle allows resuming.
        if(!PendingRegistered &&
                (CreateFlags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) == 0 &&
                (DesiredAccess & (THREAD_SUSPEND_RESUME | GENERIC_ALL)) != 0)
        {
            CreateFlags |= THREAD_CREATE_FLAGS_CREATE_SUSPENDED;
            ForceSuspended = true;
        }
        Log("NtCreateThreadEx with THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER by %u\r\n", pid);
    }

    NTSTATUS Status = Undocumented::NtCreateThreadEx(
                          ThreadHandle,
                          DesiredAccess,
                          ObjectAttributes,
                          ProcessHandle,
                          StartRoutine,
                          Argument,
                          CreateFlags,
                          ZeroBits,
                          StackSize,
                          MaximumStackSize,
                          AttributeList);
    if(PendingRegistered)
    {
        PETHREAD CreatedThread = nullptr;
        PopPendingThreadHide(
            PsGetCurrentThread(),
            (HANDLE)(ULONG_PTR)targetPid,
            &CreatedThread);
        if(!NT_SUCCESS(Status))
        {
            if(CreatedThread != nullptr)
                RemoveVirtualThreadHide(CreatedThread);
        }
        else if(CreatedThread == nullptr)
        {
            RegisterCreatedVirtualThreadHide(ThreadHandle, false);
        }
    }
    else if(NT_SUCCESS(Status) && VirtualizeThreadHide)
    {
        RegisterCreatedVirtualThreadHide(ThreadHandle, ForceSuspended);
    }
    return Status;
}

int Hooks::Initialize()
{
    InitializeDebugObjectTypeSignature();
    KeInitializeMutex(&gDebugPortMutex, 0);
    KeInitializeSpinLock(&gVirtualThreadHideLock);
    gPendingThreadHideCount = 0;
    gVirtualThreadHideEntryCount = 0;
    KeInitializeSpinLock(&gVirtualDebugRegistersLock);
    gVirtualDebugRegistersEntryCount = 0;
    gProcessNotifyRegistered = NT_SUCCESS(PsSetCreateProcessNotifyRoutine(ProcessNotifyCallback, FALSE));
    gThreadNotifyRegistered = NT_SUCCESS(PsSetCreateThreadNotifyRoutine(ThreadNotifyCallback));

    int hook_count = 0;
    hNtQueryInformationProcess = SSDT::Hook("NtQueryInformationProcess", (void*)HookNtQueryInformationProcess);
    if(hNtQueryInformationProcess)
        hook_count++;
    hNtSetInformationProcess = SSDT::Hook("NtSetInformationProcess", (void*)HookNtSetInformationProcess);
    if(hNtSetInformationProcess)
        hook_count++;
    hNtQueryInformationThread = SSDT::Hook("NtQueryInformationThread", (void*)HookNtQueryInformationThread);
    if(hNtQueryInformationThread)
        hook_count++;
    hNtQueryObject = SSDT::Hook("NtQueryObject", (void*)HookNtQueryObject);
    if(hNtQueryObject)
        hook_count++;
    hNtQuerySystemInformation = SSDT::Hook("NtQuerySystemInformation", (void*)HookNtQuerySystemInformation);
    if(hNtQuerySystemInformation)
        hook_count++;
    hNtSetInformationThread = SSDT::Hook("NtSetInformationThread", (void*)HookNtSetInformationThread);
    if(hNtSetInformationThread)
        hook_count++;
    hNtClose = SSDT::Hook("NtClose", (void*)HookNtClose);
    if(hNtClose)
        hook_count++;
    hNtDuplicateObject = SSDT::Hook("NtDuplicateObject", (void*)HookNtDuplicateObject);
    if(hNtDuplicateObject)
        hook_count++;
    hNtGetContextThread = SSDT::Hook("NtGetContextThread", (void*)HookNtGetContextThread);
    if(hNtGetContextThread)
        hook_count++;
    hNtSetContextThread = SSDT::Hook("NtSetContextThread", (void*)HookNtSetContextThread);
    if(hNtSetContextThread)
        hook_count++;
    hNtSystemDebugControl = SSDT::Hook("NtSystemDebugControl", (void*)HookNtSystemDebugControl);
    if(hNtSystemDebugControl)
        hook_count++;
    if((NtBuildNumber & 0xFFFF) >= 6000)
    {
        hNtCreateThreadEx = SSDT::Hook("NtCreateThreadEx", (void*)HookNtCreateThreadEx);
        if(hNtCreateThreadEx)
            hook_count++;
    }
    return hook_count;
}

void Hooks::Deinitialize()
{
    SSDT::Unhook(hNtQueryInformationProcess, true);
    SSDT::Unhook(hNtSetInformationProcess, true);
    SSDT::Unhook(hNtQueryInformationThread, true);
    SSDT::Unhook(hNtQueryObject, true);
    SSDT::Unhook(hNtQuerySystemInformation, true);
    SSDT::Unhook(hNtSetInformationThread, true);
    SSDT::Unhook(hNtClose, true);
    SSDT::Unhook(hNtDuplicateObject, true);
    SSDT::Unhook(hNtGetContextThread, true);
    SSDT::Unhook(hNtSetContextThread, true);
    SSDT::Unhook(hNtSystemDebugControl, true);
    if((NtBuildNumber & 0xFFFF) >= 6000)
    {
        SSDT::Unhook(hNtCreateThreadEx, true);
    }

    if(gThreadNotifyRegistered)
    {
        PsRemoveCreateThreadNotifyRoutine(ThreadNotifyCallback);
        gThreadNotifyRegistered = false;
    }

    if(gProcessNotifyRegistered)
    {
        PsSetCreateProcessNotifyRoutine(ProcessNotifyCallback, TRUE);
        gProcessNotifyRegistered = false;
    }

    ClearVirtualThreadHides(0, true);
    ClearVirtualDebugRegisters(0, true);
}
