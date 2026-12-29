# Abstract

The _rootkitmon_ plug-in detects various rootkit techniques in kernel.

## Description

List of things rootkitmon monitors:

* `IDT`, `GDT` tables
* `GDTR`, `IDTR`, `LSTAR` registers
* `nonpaged, non writtable driver code sections`
* `DriverOjbect, DeviceObject chain`
* `FwpmCalloutAdd0` and `FltRegisterFilter` functions
* `HalPrivateDispatchTable`
* `g_CiEnabled` and `g_CiCallbacks`
* `ObjectCallbacks` and `ObjectType` callbacks

The lists it follows are the guest's own, and a driver can make one that has no
end. A driver has at most 4096 devices here and all volumes together 65536 filter
callbacks; past that, or where a link leads out of memory, the beginning is
compared and a record with `"Event": "not_tracked"` says so.
