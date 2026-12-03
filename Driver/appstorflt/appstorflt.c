#include <ntifs.h>
#include <ntddk.h>
#include <ntddstor.h>
#define APPSTORFLT_KERNEL_INTERNALS
#include "ioctl.h"

#define APPSTORFLT_TAG 'tfiH'

static SIZE_T CountStrA(const CHAR* p, SIZE_T cap) {
    SIZE_T i = 0;
    while (i < cap && p[i] != '\0') ++i;
    return i;
}

static APPSTORFLT_GLOBAL g;

typedef struct _FILTER_EXT {
    PDEVICE_OBJECT NextLower;
    BOOLEAN IsStorageFilter;
} FILTER_EXT, *PFILTER_EXT;

NTSTATUS SmbiosPatchPhysical(PAPPSTORFLT_GLOBAL g);

static NTSTATUS CompletionRoutine(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);

    if (Irp->PendingReturned) {
        IoMarkIrpPending(Irp);
    }

    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
        sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY &&
        NT_SUCCESS(Irp->IoStatus.Status))
    {
        // METHOD_BUFFERED shares one system buffer, so once the lower driver
        // writes the descriptor, q->PropertyId is really d->Version. It only
        // compared equal because StorageDeviceProperty and Version are both 0.
        // The query id is captured before the call and passed as context.
        if ((ULONG)(ULONG_PTR)Context == StorageDeviceProperty &&
            Irp->IoStatus.Information >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
            PSTORAGE_DEVICE_DESCRIPTOR d = (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;
            KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
            BOOLEAN have = g.DiskSerialSet;
            CHAR buf[64];
            RtlCopyMemory(buf, g.DiskSerial, sizeof(buf));
            KeReleaseMutex(&g.Lock, FALSE);

            // d->Size is set by the lower driver, not the OS. If d->Size exceeds the
            // actual system-buffer length the completion wrote, trusting room = d->Size -
            // d->SerialNumberOffset lets us scribble past the buffer tail. Cap by the real
            // bytes-returned value Information.
            ULONG_PTR info = Irp->IoStatus.Information;
            if (have && d->SerialNumberOffset != 0 &&
                d->SerialNumberOffset < d->Size &&
                d->Size <= info)
            {
                PCHAR serial = (PCHAR)d + d->SerialNumberOffset;
                SIZE_T room = info - d->SerialNumberOffset;
                SIZE_T len = CountStrA(buf, sizeof(buf));
                // Zeroing to the end of the whole buffer wiped every field that
                // follows the serial (product id, revision, vendor id, the
                // offsets themselves), so Model read back empty. Bound the
                // overwrite to the old string and space-pad to keep its length.
                SIZE_T old = 0;
                while (old < room && serial[old]) ++old;
                if (len <= old) {
                    RtlCopyMemory(serial, buf, len);
                    for (SIZE_T i = len; i < old; ++i) serial[i] = ' ';
                    InterlockedIncrement(&g.DiskIntercepts);
                }
            }
        }
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FilterDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    if (ext && ext->IsStorageFilter && ext->NextLower) {
        if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL &&
            sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_STORAGE_QUERY_PROPERTY)
        {
            PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
            IoCopyCurrentIrpStackLocationToNext(Irp);
            IoSetCompletionRoutine(Irp, CompletionRoutine,
                                   (PVOID)(ULONG_PTR)(q ? q->PropertyId : 0),
                                   TRUE, TRUE, TRUE);
            return IoCallDriver(ext->NextLower, Irp);
        }
        IoSkipCurrentIrpStackLocation(Irp);
        return IoCallDriver(ext->NextLower, Irp);
    }

    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS ControlDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG_PTR info = 0;

    switch (sp->MajorFunction) {
    case IRP_MJ_CREATE: {
        // Every ioctl is FILE_ANY_ACCESS; without this an unprivileged
        // process can rewrite serials under a running game.
        SECURITY_SUBJECT_CONTEXT ctx;
        SeCaptureSubjectContext(&ctx);
        if (!SeTokenIsAdmin(SeQuerySubjectContextToken(&ctx)))
            st = STATUS_ACCESS_DENIED;
        SeReleaseSubjectContext(&ctx);
        break;
    }
    case IRP_MJ_CLOSE:
    case IRP_MJ_CLEANUP:
        break;

    case IRP_MJ_DEVICE_CONTROL: {
        ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
        ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
        PVOID buf = Irp->AssociatedIrp.SystemBuffer;

        switch (code) {
        case IOCTL_APPSTORFLT_PING:
            info = 0;
            break;

        case IOCTL_APPSTORFLT_SET_DISK_SERIAL:
            if (buf && inLen >= sizeof(APPSTORFLT_DISK_SERIAL)) {
                PAPPSTORFLT_DISK_SERIAL p = (PAPPSTORFLT_DISK_SERIAL)buf;
                SIZE_T copy = sizeof(g.DiskSerial) - 1;
                if (sizeof(p->Serial) < copy) copy = sizeof(p->Serial);
                KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
                RtlZeroMemory(g.DiskSerial, sizeof(g.DiskSerial));
                RtlCopyMemory(g.DiskSerial, p->Serial, copy);
                g.DiskSerialSet = TRUE;
                KeReleaseMutex(&g.Lock, FALSE);
            } else st = STATUS_INVALID_PARAMETER;
            break;

        case IOCTL_APPSTORFLT_SET_SMBIOS_SERIALS:
            if (buf && inLen >= sizeof(APPSTORFLT_SMBIOS_SERIALS)) {
                PAPPSTORFLT_SMBIOS_SERIALS p = (PAPPSTORFLT_SMBIOS_SERIALS)buf;
                // KMUTEX, not a fast mutex: MmMapIoSpace requires IRQL == PASSIVE_LEVEL
                // and a fast mutex would hold us at APC_LEVEL. Serialises concurrent
                // patches that would otherwise double-map the same physical page.
                KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
                RtlCopyMemory(g.SysSerial,   p->SystemSerial,    sizeof(g.SysSerial));
                RtlCopyMemory(g.BoardSerial, p->BaseboardSerial, sizeof(g.BoardSerial));
                RtlCopyMemory(g.SysUuid,     p->SystemUuid,      sizeof(g.SysUuid));
                NTSTATUS sp_st = SmbiosPatchPhysical(&g);
                InterlockedExchange((LONG*)&g.SmbiosPatched, NT_SUCCESS(sp_st) ? 1 : 0);
                KeReleaseMutex(&g.Lock, FALSE);
                st = sp_st;
            } else st = STATUS_INVALID_PARAMETER;
            break;

        case IOCTL_APPSTORFLT_SET_SMBIOS_STRINGS:
            if (buf && inLen >= sizeof(APPSTORFLT_SMBIOS_STRINGS)) {
                PAPPSTORFLT_SMBIOS_STRINGS p = (PAPPSTORFLT_SMBIOS_STRINGS)buf;
                KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
                RtlCopyMemory(g.BiosVendor,  p->BiosVendor,    sizeof(g.BiosVendor));
                RtlCopyMemory(g.SysVendor,   p->SystemVendor,  sizeof(g.SysVendor));
                RtlCopyMemory(g.SysProduct,  p->SystemProduct, sizeof(g.SysProduct));
                st = SmbiosPatchPhysical(&g);
                InterlockedExchange((LONG*)&g.SmbiosPatched, NT_SUCCESS(st) ? 1 : 0);
                KeReleaseMutex(&g.Lock, FALSE);
            } else st = STATUS_INVALID_PARAMETER;
            break;

        case IOCTL_APPSTORFLT_RESTORE:
            KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
            g.DiskSerialSet = FALSE;
            if (g.HaveOriginals) {
                RtlCopyMemory(g.SysSerial,    g.OrigSysSerial,   sizeof(g.SysSerial));
                RtlCopyMemory(g.BoardSerial,  g.OrigBoardSerial, sizeof(g.BoardSerial));
                RtlCopyMemory(g.SysUuid,      g.OrigSysUuid,     sizeof(g.SysUuid));
                RtlCopyMemory(g.BiosVendor,   g.OrigBiosVendor,  sizeof(g.BiosVendor));
                RtlCopyMemory(g.SysVendor,    g.OrigSysVendor,   sizeof(g.SysVendor));
                RtlCopyMemory(g.SysProduct,   g.OrigSysProduct,  sizeof(g.SysProduct));
                st = SmbiosPatchPhysical(&g);
                g.HaveOriginals = FALSE;
            }
            KeReleaseMutex(&g.Lock, FALSE);
            break;

        case IOCTL_APPSTORFLT_STATUS:
            if (buf && sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(APPSTORFLT_STATUS)) {
                PAPPSTORFLT_STATUS s = (PAPPSTORFLT_STATUS)buf;
                RtlZeroMemory(s, sizeof(*s));
                s->Loaded = 1;
                s->StorageFilterAttached = InterlockedCompareExchange(&g.FilterCount, 0, 0) > 0 ? 1 : 0;
                s->SmbiosPatched = InterlockedCompareExchange((LONG*)&g.SmbiosPatched, 0, 0) ? 1 : 0;
                s->DiskIntercepts = (ULONG)g.DiskIntercepts;
                KeWaitForSingleObject(&g.Lock, Executive, KernelMode, FALSE, NULL);
                RtlCopyMemory(s->CurrentDiskSerial,   g.DiskSerial, sizeof(s->CurrentDiskSerial));
                RtlCopyMemory(s->CurrentSystemSerial, g.SysSerial,  sizeof(s->CurrentSystemSerial));
                KeReleaseMutex(&g.Lock, FALSE);
                info = sizeof(APPSTORFLT_STATUS);
            } else st = STATUS_BUFFER_TOO_SMALL;
            break;

        default:
            st = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        break;
    }
    default:
        st = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

static NTSTATUS AddDevice(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDeviceObject)
{
    PDEVICE_OBJECT filter = NULL;
    NTSTATUS st = IoCreateDevice(DriverObject, sizeof(FILTER_EXT),
        NULL, FILE_DEVICE_DISK, FILE_DEVICE_SECURE_OPEN, FALSE, &filter);
    if (!NT_SUCCESS(st)) return st;

    PFILTER_EXT ext = (PFILTER_EXT)filter->DeviceExtension;
    RtlZeroMemory(ext, sizeof(*ext));
    ext->IsStorageFilter = TRUE;
    IoAttachDeviceToDeviceStackSafe(filter, PhysicalDeviceObject, &ext->NextLower);
    if (!ext->NextLower) {
        IoDeleteDevice(filter);
        return STATUS_NO_SUCH_DEVICE;
    }
    filter->Flags |= ext->NextLower->Flags & (DO_DIRECT_IO | DO_BUFFERED_IO | DO_POWER_PAGABLE);
    filter->AlignmentRequirement = ext->NextLower->AlignmentRequirement;
    filter->SectorSize = ext->NextLower->SectorSize;
    filter->Flags &= ~DO_DEVICE_INITIALIZING;
    InterlockedIncrement(&g.FilterCount);
    return STATUS_SUCCESS;
}

static VOID DriverUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);
    IoDeleteSymbolicLink(&g.SymLink);
    if (g.ControlDevice) IoDeleteDevice(g.ControlDevice);
}

static NTSTATUS TopDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    if (DeviceObject == g.ControlDevice) return ControlDispatch(DeviceObject, Irp);
    return FilterDispatch(DeviceObject, Irp);
}

static NTSTATUS PnpDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);

    if (DeviceObject == g.ControlDevice) {
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }

    if (sp->MinorFunction == IRP_MN_REMOVE_DEVICE) {
        IoSkipCurrentIrpStackLocation(Irp);
        NTSTATUS st = IoCallDriver(ext->NextLower, Irp);
        IoDetachDevice(ext->NextLower);
        InterlockedDecrement(&g.FilterCount);
        IoDeleteDevice(DeviceObject);
        return st;
    }

    IoSkipCurrentIrpStackLocation(Irp);
    return IoCallDriver(ext->NextLower, Irp);
}

static NTSTATUS PowerDispatch(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PFILTER_EXT ext = (PFILTER_EXT)DeviceObject->DeviceExtension;
    if (DeviceObject == g.ControlDevice) {
        PoStartNextPowerIrp(Irp);
        Irp->IoStatus.Status = STATUS_SUCCESS;
        IoCompleteRequest(Irp, IO_NO_INCREMENT);
        return STATUS_SUCCESS;
    }
    PoStartNextPowerIrp(Irp);
    IoSkipCurrentIrpStackLocation(Irp);
    return PoCallDriver(ext->NextLower, Irp);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g, sizeof(g));
    g.DriverObject = DriverObject;
    KeInitializeMutex(&g.Lock, 0);

    UNICODE_STRING devName;
    RtlInitUnicodeString(&devName, APPSTORFLT_DEVICE);
    NTSTATUS st = IoCreateDevice(DriverObject, 0, &devName,
        APPSTORFLT_DEVICE_TYPE, FILE_DEVICE_SECURE_OPEN, FALSE, &g.ControlDevice);
    if (!NT_SUCCESS(st)) return st;

    RtlInitUnicodeString(&g.SymLink, APPSTORFLT_SYMLINK);
    st = IoCreateSymbolicLink(&g.SymLink, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(g.ControlDevice);
        return st;
    }

    for (ULONG i = 0; i < IRP_MJ_MAXIMUM_FUNCTION; ++i)
        DriverObject->MajorFunction[i] = TopDispatch;
    DriverObject->MajorFunction[IRP_MJ_PNP] = PnpDispatch;
    DriverObject->MajorFunction[IRP_MJ_POWER] = PowerDispatch;
    DriverObject->DriverExtension->AddDevice = AddDevice;
    DriverObject->DriverUnload = DriverUnload;

    return STATUS_SUCCESS;
}
