#include "log.h"

static UNICODE_STRING LogFilename;
static wchar_t LogFilenameBuffer[256];
static char LogPrefix[128] = "[Driver] ";
static bool LogEnabled = false;

static void ReadLogSettings(const PUNICODE_STRING RegistryPath, bool* OutLogEnabled, PUNICODE_STRING OutCustomPath)
{
    *OutLogEnabled = false;
    OutCustomPath->Length = 0;

    if(RegistryPath == nullptr || RegistryPath->Buffer == nullptr || RegistryPath->Length == 0)
        return;

    OBJECT_ATTRIBUTES KeyAttributes;
    InitializeObjectAttributes(&KeyAttributes,
                               RegistryPath,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               nullptr,
                               nullptr);
    HANDLE KeyHandle = nullptr;
    if(!NT_SUCCESS(ZwOpenKey(&KeyHandle, KEY_QUERY_VALUE, &KeyAttributes)))
        return;

    UNICODE_STRING EnabledValueName;
    RtlInitUnicodeString(&EnabledValueName, L"LogEnabled");
    UCHAR EnabledBuffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)] = {};
    ULONG ResultLength = 0;
    if(NT_SUCCESS(ZwQueryValueKey(KeyHandle,
                                  &EnabledValueName,
                                  KeyValuePartialInformation,
                                  EnabledBuffer,
                                  sizeof(EnabledBuffer),
                                  &ResultLength)))
    {
        const PKEY_VALUE_PARTIAL_INFORMATION Info =
            (PKEY_VALUE_PARTIAL_INFORMATION)EnabledBuffer;
        if(Info->Type == REG_DWORD && Info->DataLength == sizeof(ULONG))
        {
            ULONG Value = 0;
            RtlCopyMemory(&Value, Info->Data, sizeof(Value));
            *OutLogEnabled = (Value != 0);
        }
    }

    UNICODE_STRING PathValueName;
    RtlInitUnicodeString(&PathValueName, L"LogPath");
    UCHAR PathBuffer[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(LogFilenameBuffer)] = {};
    ResultLength = 0;
    if(NT_SUCCESS(ZwQueryValueKey(KeyHandle,
                                  &PathValueName,
                                  KeyValuePartialInformation,
                                  PathBuffer,
                                  sizeof(PathBuffer),
                                  &ResultLength)))
    {
        const PKEY_VALUE_PARTIAL_INFORMATION Info =
            (PKEY_VALUE_PARTIAL_INFORMATION)PathBuffer;
        if(Info->Type == REG_SZ && Info->DataLength >= sizeof(WCHAR))
        {
            const PWCHAR RawChars = (PWCHAR)Info->Data;
            USHORT CharCount = (USHORT)(Info->DataLength / sizeof(WCHAR));
            while(CharCount > 0 && RawChars[CharCount - 1] == L'\0')
                CharCount--;

            if(CharCount > 0)
            {
                UNICODE_STRING RawPath;
                RawPath.Buffer = RawChars;
                RawPath.Length = (USHORT)(CharCount * sizeof(WCHAR));
                RawPath.MaximumLength = RawPath.Length;

                NTSTATUS AppendStatus = STATUS_SUCCESS;
                if(RawChars[0] != L'\\')
                    AppendStatus = RtlAppendUnicodeToString(OutCustomPath, L"\\DosDevices\\");
                if(NT_SUCCESS(AppendStatus))
                    AppendStatus = RtlAppendUnicodeStringToString(OutCustomPath, &RawPath);
                if(!NT_SUCCESS(AppendStatus))
                    OutCustomPath->Length = 0;
            }
        }
    }

    ZwClose(KeyHandle);
}

void InitLog(const PUNICODE_STRING RegistryPath, const PUNICODE_STRING DriverName)
{
    RtlInitEmptyUnicodeString(&LogFilename, LogFilenameBuffer, sizeof(LogFilenameBuffer));
    ReadLogSettings(RegistryPath, &LogEnabled, &LogFilename);

    if(DriverName != nullptr && DriverName->Buffer != nullptr && DriverName->Length > 0)
    {
        const NTSTATUS PrefixStatus = RtlStringCbPrintfA(
                                          LogPrefix,
                                          sizeof(LogPrefix),
                                          "[%.*ws] ",
                                          (int)(DriverName->Length / sizeof(WCHAR)),
                                          DriverName->Buffer);
        if(!NT_SUCCESS(PrefixStatus) && PrefixStatus != STATUS_BUFFER_OVERFLOW)
            RtlStringCbCopyA(LogPrefix, sizeof(LogPrefix), "[Driver] ");
        LogPrefix[ARRAYSIZE(LogPrefix) - 1] = '\0';
    }

    if(LogFilename.Length == 0)
    {
        RtlAppendUnicodeToString(&LogFilename, L"\\DosDevices\\C:\\");
        if(DriverName != nullptr)
            RtlAppendUnicodeStringToString(&LogFilename, DriverName);
        RtlAppendUnicodeToString(&LogFilename, L".log");
    }

    Log("Log file initialized: %.*ws\r\n",
        LogFilename.Length / sizeof(WCHAR), LogFilename.Buffer);
}

const char* GetLogPrefix()
{
    return LogPrefix;
}

void Log(const char* format, ...)
{
    if(format == nullptr)
        return;
#ifndef _DEBUG
    if(!LogEnabled)
        return;
#endif

    char msg[1024] = "";
    char* body = msg;
    size_t remaining = sizeof(msg);
    if(!NT_SUCCESS(RtlStringCbCopyExA(msg, sizeof(msg), LogPrefix, &body, &remaining, 0)))
        return;

    va_list vl;
    va_start(vl, format);
    const NTSTATUS FormatStatus =
        RtlStringCbVPrintfA(body, remaining, format, vl);
    va_end(vl);
    if(!NT_SUCCESS(FormatStatus) && FormatStatus != STATUS_BUFFER_OVERFLOW)
        return;
    msg[ARRAYSIZE(msg) - 1] = '\0';
#ifdef _DEBUG
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "%s", msg);
    if(!LogEnabled)
        return;
#endif
    OBJECT_ATTRIBUTES objAttr;
    InitializeObjectAttributes(&objAttr, &LogFilename,
                               OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                               NULL, NULL);
    if(KeGetCurrentIrql() != PASSIVE_LEVEL)
    {
#ifdef _DEBUG
        DbgPrint("%sKeGetCurrentIrql != PASSIVE_LEVEL!\n", LogPrefix);
#endif
        return;
    }
    HANDLE handle;
    IO_STATUS_BLOCK ioStatusBlock;
    NTSTATUS ntstatus = ZwCreateFile(&handle,
                                     FILE_APPEND_DATA,
                                     &objAttr, &ioStatusBlock, NULL,
                                     FILE_ATTRIBUTE_NORMAL,
                                     FILE_SHARE_WRITE | FILE_SHARE_READ,
                                     FILE_OPEN_IF,
                                     FILE_SYNCHRONOUS_IO_NONALERT,
                                     NULL, 0);
    if(NT_SUCCESS(ntstatus))
    {
        size_t cb;
        ntstatus = RtlStringCbLengthA(msg, sizeof(msg), &cb);
        if(NT_SUCCESS(ntstatus))
            ZwWriteFile(handle, NULL, NULL, NULL, &ioStatusBlock, msg, (ULONG)cb, NULL, NULL);
        ZwClose(handle);
    }
}
