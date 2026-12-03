/*
 * dg_filter.c - benign WDM upper filter driver (pass-through) used as the
 * "unrelated legitimate sample" in Experiment D. It attaches to a device stack
 * in AddDevice and forwards every IRP unchanged to the lower driver.
 * Compiled for STATIC ANALYSIS ONLY; never loaded or executed.
 */
#include <ntddk.h>

#define DGF_POOL_TAG 0x46677844 /* 'DxgF' */

typedef struct _DGF_EXTENSION {
    PDEVICE_OBJECT Lower;
    PDEVICE_OBJECT Pdo;
} DGF_EXTENSION, *PDGF_EXTENSION;

static NTSTATUS NTAPI DgfPassThrough(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDGF_EXTENSION ext = (PDGF_EXTENSION)DeviceObject->DeviceExtension;
    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->Lower, Irp);
}

static NTSTATUS NTAPI DgfPnp(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PDGF_EXTENSION ext = (PDGF_EXTENSION)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    UCHAR minor = stack->MinorFunction;
    NTSTATUS status;

    IoSkipCurrentIrpStackLocation(Irp);
    status = IoCallDriver(ext->Lower, Irp);
    if (minor == IRP_MN_REMOVE_DEVICE) {
        IoDetachDevice(ext->Lower);
        IoDeleteDevice(DeviceObject);
    }
    return status;
}

static NTSTATUS NTAPI DgfAddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT Pdo)
{
    PDEVICE_OBJECT filter = NULL;
    PDGF_EXTENSION ext;
    NTSTATUS status;

    status = IoCreateDevice(DriverObject, sizeof(DGF_EXTENSION), NULL,
                            FILE_DEVICE_UNKNOWN, 0, FALSE, &filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    ext = (PDGF_EXTENSION)filter->DeviceExtension;
    ext->Pdo = Pdo;
    ext->Lower = IoAttachDeviceToDeviceStack(filter, Pdo);
    if (ext->Lower == NULL) {
        IoDeleteDevice(filter);
        return STATUS_NO_SUCH_DEVICE;
    }
    filter->Flags |= ext->Lower->Flags & (DO_BUFFERED_IO | DO_DIRECT_IO | DO_POWER_PAGABLE);
    filter->DeviceType = ext->Lower->DeviceType;
    filter->Characteristics = ext->Lower->Characteristics;
    filter->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}

static VOID NTAPI DgfUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS NTAPI DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    ULONG i;
    UNREFERENCED_PARAMETER(RegistryPath);

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) {
        DriverObject->MajorFunction[i] = DgfPassThrough;
    }
    DriverObject->MajorFunction[IRP_MJ_PNP] = DgfPnp;
    DriverObject->DriverExtension->AddDevice = DgfAddDevice;
    DriverObject->DriverUnload = DgfUnload;
    return STATUS_SUCCESS;
}
