/*
 * dg_sample.c - benign WDM software-only control-device driver used as the
 * DriverGate trusted reference fixture.
 *
 * Purpose: an educational, harmless driver that exposes a device object with
 * three buffered IOCTLs (get version, increment a counter, reverse a buffer).
 * It is compiled with mingw-w64 for STATIC ANALYSIS ONLY. It is never loaded,
 * installed or executed by DriverGate.
 *
 * Compile-time variants (used by the evaluation, see fixtures/build.sh):
 *   DG_EXTRA_CHECKSUM  - adds one extra IOCTL that computes a checksum of the
 *                        input buffer in a temporary pool allocation
 *                        (Experiment C1: additional benign responsibility).
 *   DG_EXTRA_PROCNOTIFY - additionally registers a process-creation notify
 *                        callback that only counts events (Experiment C2:
 *                        additional security-relevant but non-malicious
 *                        responsibility).
 */
#include <ntddk.h>

#define DG_POOL_TAG     0x70536744 /* 'DgSp' */
#define DG_SCRATCH_TAG  0x6B436744 /* 'DgCk' */
#define DG_DEVICE_TYPE  0x8337
#define DG_VERSION      0x00010002

#define IOCTL_DG_GET_VERSION CTL_CODE(DG_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_DG_INCREMENT   CTL_CODE(DG_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DG_REVERSE     CTL_CODE(DG_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DG_CHECKSUM    CTL_CODE(DG_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_DG_PROC_EVENTS CTL_CODE(DG_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS)

#if defined(DG_EXTRA_PROCNOTIFY) && !defined(DG_EXTRA_CHECKSUM)
#define DG_EXTRA_CHECKSUM 1
#endif

typedef struct _DG_STATE {
    LONG Counter;
    ULONG Version;
    LONG ProcessEvents;
} DG_STATE, *PDG_STATE;

static PDG_STATE g_State;
static PDEVICE_OBJECT g_Device;

static NTSTATUS DgCompleteRequest(PIRP Irp, NTSTATUS Status, ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS NTAPI DgCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return DgCompleteRequest(Irp, STATUS_SUCCESS, 0);
}

static ULONG DgReverseBuffer(PUCHAR Buffer, ULONG Length)
{
    ULONG i;
    for (i = 0; i < Length / 2; i++) {
        UCHAR t = Buffer[i];
        Buffer[i] = Buffer[Length - 1 - i];
        Buffer[Length - 1 - i] = t;
    }
    return Length;
}

#ifdef DG_EXTRA_CHECKSUM
static NTSTATUS DgChecksumBuffer(const UCHAR *Input, ULONG Length, PULONG Result)
{
    PUCHAR scratch;
    ULONG a = 1, b = 0, i;

    if (Length == 0 || Length > 0x10000) {
        return STATUS_INVALID_PARAMETER;
    }
    scratch = (PUCHAR)ExAllocatePoolWithTag(NonPagedPool, Length, DG_SCRATCH_TAG);
    if (scratch == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(scratch, Input, Length);
    for (i = 0; i < Length; i++) {
        a = (a + scratch[i]) % 65521;
        b = (b + a) % 65521;
    }
    ExFreePoolWithTag(scratch, DG_SCRATCH_TAG);
    *Result = (b << 16) | a;
    return STATUS_SUCCESS;
}
#endif

static NTSTATUS NTAPI DgDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (code) {
    case IOCTL_DG_GET_VERSION:
        if (outLen < sizeof(ULONG) || buffer == NULL) {
            return DgCompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        *(PULONG)buffer = g_State->Version;
        return DgCompleteRequest(Irp, STATUS_SUCCESS, sizeof(ULONG));

    case IOCTL_DG_INCREMENT:
        if (outLen < sizeof(LONG) || buffer == NULL) {
            return DgCompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        *(PLONG)buffer = InterlockedIncrement(&g_State->Counter);
        return DgCompleteRequest(Irp, STATUS_SUCCESS, sizeof(LONG));

    case IOCTL_DG_REVERSE:
        if (inLen == 0 || inLen > outLen || buffer == NULL) {
            return DgCompleteRequest(Irp, STATUS_INVALID_PARAMETER, 0);
        }
        return DgCompleteRequest(Irp, STATUS_SUCCESS, DgReverseBuffer((PUCHAR)buffer, inLen));

#ifdef DG_EXTRA_CHECKSUM
    case IOCTL_DG_CHECKSUM: {
        ULONG sum = 0;
        NTSTATUS status;
        if (outLen < sizeof(ULONG) || buffer == NULL) {
            return DgCompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        status = DgChecksumBuffer((const UCHAR *)buffer, inLen, &sum);
        if (!NT_SUCCESS(status)) {
            return DgCompleteRequest(Irp, status, 0);
        }
        *(PULONG)buffer = sum;
        return DgCompleteRequest(Irp, STATUS_SUCCESS, sizeof(ULONG));
    }
#endif

#ifdef DG_EXTRA_PROCNOTIFY
    case IOCTL_DG_PROC_EVENTS:
        if (outLen < sizeof(LONG) || buffer == NULL) {
            return DgCompleteRequest(Irp, STATUS_BUFFER_TOO_SMALL, 0);
        }
        *(PLONG)buffer = g_State->ProcessEvents;
        return DgCompleteRequest(Irp, STATUS_SUCCESS, sizeof(LONG));
#endif

    default:
        return DgCompleteRequest(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }
}

#ifdef DG_EXTRA_PROCNOTIFY
/* Counts process-creation events. Reads nothing and changes nothing else. */
static VOID NTAPI DgProcessNotify(HANDLE ParentId, HANDLE ProcessId, BOOLEAN Create)
{
    UNREFERENCED_PARAMETER(ParentId);
    UNREFERENCED_PARAMETER(ProcessId);
    if (Create && g_State != NULL) {
        InterlockedIncrement(&g_State->ProcessEvents);
    }
}
#endif

static VOID NTAPI DgUnload(PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING link;
    UNREFERENCED_PARAMETER(DriverObject);

#ifdef DG_EXTRA_PROCNOTIFY
    PsSetCreateProcessNotifyRoutine(DgProcessNotify, TRUE);
#endif
    RtlInitUnicodeString(&link, L"\\DosDevices\\DgSample");
    IoDeleteSymbolicLink(&link);
    if (g_Device != NULL) {
        IoDeleteDevice(g_Device);
    }
    if (g_State != NULL) {
        ExFreePoolWithTag(g_State, DG_POOL_TAG);
    }
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING name, link;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    g_State = (PDG_STATE)ExAllocatePoolWithTag(NonPagedPool, sizeof(DG_STATE), DG_POOL_TAG);
    if (g_State == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(g_State, sizeof(DG_STATE));
    g_State->Version = DG_VERSION;

    RtlInitUnicodeString(&name, L"\\Device\\DgSample");
    status = IoCreateDevice(DriverObject, 0, &name, DG_DEVICE_TYPE,
                            FILE_DEVICE_SECURE_OPEN, FALSE, &g_Device);
    if (!NT_SUCCESS(status)) {
        ExFreePoolWithTag(g_State, DG_POOL_TAG);
        g_State = NULL;
        return status;
    }

    RtlInitUnicodeString(&link, L"\\DosDevices\\DgSample");
    status = IoCreateSymbolicLink(&link, &name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        ExFreePoolWithTag(g_State, DG_POOL_TAG);
        g_State = NULL;
        return status;
    }

#ifdef DG_EXTRA_PROCNOTIFY
    status = PsSetCreateProcessNotifyRoutine(DgProcessNotify, FALSE);
    if (!NT_SUCCESS(status)) {
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(g_Device);
        g_Device = NULL;
        ExFreePoolWithTag(g_State, DG_POOL_TAG);
        g_State = NULL;
        return status;
    }
#endif

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DgCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DgCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DgDeviceControl;
    DriverObject->DriverUnload = DgUnload;
    g_Device->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
