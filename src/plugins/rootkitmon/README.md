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
* `KeServiceDescriptorTable`, `KeServiceDescriptorTableShadow` and `KeServiceDescriptorTableFilter`
* `ObjectCallbacks` and `ObjectType` callbacks

PatchGuard writes its own `LSTAR` for a moment, the address of a `ret`. Such a write
is not reported, unless the value is still there a second later or at the end of
the trace. A register is compared with the value it had at the start then too.

A driver's code is compared where the driver had it at the start of the trace, and
as much of it as there was then: at the end its header can say anything. A driver
that was loaded during the trace has nothing to be compared with. One that is in
no list any more is compared as long as its header is where it was; if something
else is there it was unloaded, or it hides, and a `not_tracked` record names it.

The lists it follows are the guest's own, and a driver can make one that has no
end. A driver has at most 4096 devices here and all volumes together 65536 filter
callbacks; past that, or where a link leads out of memory, the beginning is
compared and a record with `"Event": "not_tracked"` says so. There is one too for
what can't be read at the end of the trace; everything else is still compared.
