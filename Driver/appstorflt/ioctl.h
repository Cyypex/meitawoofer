#pragma once

#define APPSTORFLT_DEVICE_TYPE 0x8042

#define IOCTL_APPSTORFLT_PING \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_APPSTORFLT_SET_DISK_SERIAL \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_APPSTORFLT_SET_SMBIOS_SERIALS \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_APPSTORFLT_STATUS \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_APPSTORFLT_SET_SMBIOS_STRINGS \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x804, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_APPSTORFLT_RESTORE \
    CTL_CODE(APPSTORFLT_DEVICE_TYPE, 0x805, METHOD_BUFFERED, FILE_ANY_ACCESS)

#define APPSTORFLT_SYMLINK  L"\\DosDevices\\appstorflt"
#define APPSTORFLT_DEVICE   L"\\Device\\appstorflt"
#define APPSTORFLT_USERPATH L"\\\\.\\appstorflt"

#pragma pack(push, 1)
typedef struct _APPSTORFLT_DISK_SERIAL {
    CHAR Serial[64];
} APPSTORFLT_DISK_SERIAL, *PAPPSTORFLT_DISK_SERIAL;

typedef struct _APPSTORFLT_SMBIOS_SERIALS {
    CHAR SystemSerial[64];
    CHAR BaseboardSerial[64];
    CHAR SystemUuid[64];
} APPSTORFLT_SMBIOS_SERIALS, *PAPPSTORFLT_SMBIOS_SERIALS;

typedef struct _APPSTORFLT_SMBIOS_STRINGS {
    CHAR BiosVendor[64];
    CHAR SystemVendor[64];
    CHAR SystemProduct[64];
} APPSTORFLT_SMBIOS_STRINGS, *PAPPSTORFLT_SMBIOS_STRINGS;

typedef struct _APPSTORFLT_STATUS {
    ULONG Loaded;
    ULONG StorageFilterAttached;
    ULONG SmbiosPatched;
    ULONG DiskIntercepts;
    CHAR  CurrentDiskSerial[64];
    CHAR  CurrentSystemSerial[64];
} APPSTORFLT_STATUS, *PAPPSTORFLT_STATUS;
#pragma pack(pop)

// Kernel-only global shared between appstorflt.c and smbiospatch.c. Guarded
// because ioctl.h is also included by the usermode kmbridge; the types below
// are kernel-only.
#ifdef APPSTORFLT_KERNEL_INTERNALS
typedef struct _APPSTORFLT_GLOBAL {
    PDRIVER_OBJECT DriverObject;
    PDEVICE_OBJECT ControlDevice;
    UNICODE_STRING SymLink;
    CHAR DiskSerial[64];
    BOOLEAN DiskSerialSet;
    CHAR SysSerial[64];
    CHAR BoardSerial[64];
    CHAR SysUuid[64];
    CHAR BiosVendor[64];
    CHAR SysVendor[64];
    CHAR SysProduct[64];
    CHAR OrigSysSerial[64];
    CHAR OrigBoardSerial[64];
    CHAR OrigSysUuid[64];
    CHAR OrigBiosVendor[64];
    CHAR OrigSysVendor[64];
    CHAR OrigSysProduct[64];
    BOOLEAN HaveOriginals;
    BOOLEAN SmbiosPatched;
    LONG DiskIntercepts;
    LONG FilterCount;
    ULONG LastTruncated;
    KMUTEX Lock;
} APPSTORFLT_GLOBAL, *PAPPSTORFLT_GLOBAL;
#endif
