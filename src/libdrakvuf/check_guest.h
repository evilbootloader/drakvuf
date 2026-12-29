/*
 * A guest made of tables, for the unit tests of libdrakvuf: the functions of LibVMI and of xen_helper that the
 * tested code calls are defined here, in the executable, so the library's own are not used for them.
 *
 * Physical memory is a set of frames, the altp2m views map a frame to another one. Virtual memory is a separate
 * list of blocks, the same for every address space.
 */
#ifndef CHECK_GUEST_H
#define CHECK_GUEST_H

#include <glib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libvmi/libvmi.h>
#include <libvmi/events.h>
#include <libvmi/slat.h>

#include "../xen_helper/xen_helper.h"
#include "private.h"
#include "vmi.h"

#define GUEST_GFNS      0x100000 // of the guest itself, gfn 0 to this one
#define GUEST_VIEWS     8

struct va_block
{
    addr_t va;
    size_t size;
    const void* data;
    size_t period;                  // of the data in the block: one page may be mapped again and again
};

static struct
{
    GHashTable* frames;             // gfn -> page, for what was written to
    GHashTable* no_memory;          // frames of the guest that cannot be read
    GHashTable* remap[GUEST_VIEWS]; // gfn -> gfn, per altp2m view
    GHashTable* access[GUEST_VIEWS]; // gfn -> vmi_mem_access_t, per altp2m view
    uint16_t views;
    bool access_not_told;           // neither Xen nor libxc has the call that reads them
    unsigned populated;             // host pages the domain got on top of its own
    bool refuse_mem_access;         // Xen refuses to change the access rights of a frame

    vmi_event_t* int3;

    struct va_block blocks[64];
    size_t n_blocks;
    uint64_t reads;                 // of virtual memory
    uint64_t reads_max;             // they fail from here on, so that no walk lasts for ever
    size_t bytes;                   // those reads asked for
    addr_t dtb;                     // the last read of an address was to go through
    addr_t cr3_va, cr3_pa;          // the one translation vmi_pagetable_lookup knows, by page
    addr_t ksym;                    // what every kernel symbol points to
    size_t unicode_length;          // of the characters that stand for a UNICODE_STRING
} guest;

static void guest_reset(void)
{
    if (guest.frames)
        g_hash_table_destroy(guest.frames);
    if (guest.no_memory)
        g_hash_table_destroy(guest.no_memory);
    for (int i = 0; i < GUEST_VIEWS; i++)
        if (guest.remap[i])
        {
            g_hash_table_destroy(guest.remap[i]);
            g_hash_table_destroy(guest.access[i]);
        }
    memset(&guest, 0, sizeof(guest));
    guest.reads_max = 5000000;
    guest.frames = g_hash_table_new_full(g_direct_hash, g_direct_equal, NULL, g_free);
    guest.no_memory = g_hash_table_new(g_direct_hash, g_direct_equal);
    for (int i = 0; i < GUEST_VIEWS; i++)
    {
        guest.remap[i] = g_hash_table_new(g_direct_hash, g_direct_equal);
        guest.access[i] = g_hash_table_new(g_direct_hash, g_direct_equal);
    }
}

// A frame nobody wrote to holds the low byte of its number
static bool frame_read(addr_t pa, size_t count, void* buf)
{
    addr_t gfn = pa >> 12;
    const uint8_t* page = g_hash_table_lookup(guest.frames, GSIZE_TO_POINTER(gfn));

    if ((pa & 0xfff) + count > VMI_PS_4KB || g_hash_table_contains(guest.no_memory, GSIZE_TO_POINTER(gfn)))
        return false;
    if (page)
        memcpy(buf, page + (pa & 0xfff), count);
    else if (gfn <= GUEST_GFNS)
        memset(buf, gfn & 0x7f, count);
    else
        return false;
    return true;
}

static bool frame_write(addr_t pa, size_t count, const void* buf)
{
    addr_t gfn = pa >> 12;
    uint8_t* page = g_hash_table_lookup(guest.frames, GSIZE_TO_POINTER(gfn));

    if ((pa & 0xfff) + count > VMI_PS_4KB || g_hash_table_contains(guest.no_memory, GSIZE_TO_POINTER(gfn)))
        return false;
    if (!page)
    {
        if (gfn > GUEST_GFNS)
            return false;
        page = g_malloc(VMI_PS_4KB);
        memset(page, gfn & 0x7f, VMI_PS_4KB);
        g_hash_table_insert(guest.frames, GSIZE_TO_POINTER(gfn), page);
    }
    memcpy(page + (pa & 0xfff), buf, count);
    return true;
}

// The byte the guest executes at pa, in the view it runs in
static inline uint8_t guest_executes(uint16_t view, addr_t pa)
{
    uint8_t byte = 0;
    addr_t gfn = GPOINTER_TO_SIZE(g_hash_table_lookup(guest.remap[view], GSIZE_TO_POINTER(pa >> 12)));
    frame_read(gfn ? (gfn << 12) + (pa & 0xfff) : pa, 1, &byte);
    return byte;
}

static inline void guest_map_again(addr_t va, const void* data, size_t period, size_t size)
{
    g_assert(guest.n_blocks < G_N_ELEMENTS(guest.blocks));
    guest.blocks[guest.n_blocks++] = (struct va_block)
    {
        .va = va, .size = size, .data = data, .period = period
    };
}

static inline void guest_map(addr_t va, const void* data, size_t size)
{
    guest_map_again(va, data, size, size);
}

// As LibVMI: what lies before the first byte that is not mapped is read
static status_t va_read(addr_t va, size_t count, void* buf, size_t* bytes_read)
{
    size_t done = 0;

    guest.reads++;
    guest.bytes += count;
    while (done < count && guest.reads < guest.reads_max)
    {
        const struct va_block* block = NULL;
        for (size_t i = 0; i < guest.n_blocks && !block; i++)
            if (va + done >= guest.blocks[i].va && va + done - guest.blocks[i].va < guest.blocks[i].size)
                block = &guest.blocks[i];
        if (!block)
            break;
        size_t offset = va + done - block->va;
        size_t n = MIN(count - done, block->size - offset);
        offset %= block->period;
        n = MIN(n, block->period - offset);
        memcpy((uint8_t*)buf + done, (const uint8_t*)block->data + offset, n);
        done += n;
    }
    if (bytes_read)
        *bytes_read = done;
    return done == count ? VMI_SUCCESS : VMI_FAILURE;
}

// ------------------------------------------------------------------ LibVMI: physical memory, views, events

status_t vmi_read_pa(vmi_instance_t vmi, addr_t paddr, size_t count, void* buf, size_t* bytes_read)
{
    return frame_read(paddr, count, buf) ? VMI_SUCCESS : VMI_FAILURE;
}

status_t vmi_write_pa(vmi_instance_t vmi, addr_t paddr, size_t count, void* buf, size_t* bytes_written)
{
    return frame_write(paddr, count, buf) ? VMI_SUCCESS : VMI_FAILURE;
}

status_t vmi_read_8_pa(vmi_instance_t vmi, addr_t paddr, uint8_t* value)
{
    return vmi_read_pa(vmi, paddr, 1, value, NULL);
}

status_t vmi_write_8_pa(vmi_instance_t vmi, addr_t paddr, uint8_t* value)
{
    return vmi_write_pa(vmi, paddr, 1, value, NULL);
}

status_t vmi_pagetable_lookup(vmi_instance_t vmi, addr_t pt, addr_t vaddr, addr_t* paddr)
{
    if (!guest.cr3_va || vaddr >> 12 != guest.cr3_va >> 12)
        return VMI_FAILURE;
    *paddr = guest.cr3_pa + (vaddr & 0xfff);
    return VMI_SUCCESS;
}

status_t vmi_slat_control(vmi_instance_t vmi, bool state)
{
    return VMI_SUCCESS;
}

status_t vmi_slat_create(vmi_instance_t vmi, uint16_t* slat_idx)
{
    *slat_idx = ++guest.views;
    return guest.views < GUEST_VIEWS ? VMI_SUCCESS : VMI_FAILURE;
}

status_t vmi_slat_destroy(vmi_instance_t vmi, uint16_t slat_idx)
{
    return VMI_SUCCESS;
}

status_t vmi_slat_switch(vmi_instance_t vmi, uint16_t slat_idx)
{
    return VMI_SUCCESS;
}

status_t vmi_slat_change_gfn(vmi_instance_t vmi, uint16_t slat_idx, addr_t old_gfn, addr_t new_gfn)
{
    if (new_gfn == ~(addr_t)0)
        g_hash_table_remove(guest.remap[slat_idx], GSIZE_TO_POINTER(old_gfn));
    else
        g_hash_table_insert(guest.remap[slat_idx], GSIZE_TO_POINTER(old_gfn), GSIZE_TO_POINTER(new_gfn));
    return VMI_SUCCESS;
}

status_t vmi_set_mem_event(vmi_instance_t vmi, addr_t gfn, vmi_mem_access_t access, uint16_t vmm_pagetable_id)
{
    if (guest.refuse_mem_access)
        return VMI_FAILURE;
    g_hash_table_insert(guest.access[vmm_pagetable_id], GSIZE_TO_POINTER(gfn), GUINT_TO_POINTER(access));
    return VMI_SUCCESS;
}

// A page is in a view from the first time something needs it there
status_t vmi_get_mem_access(vmi_instance_t vmi, addr_t gfn, uint16_t vmm_pagetable_id, vmi_mem_access_t* access)
{
    gpointer value;
    if (guest.access_not_told || !g_hash_table_lookup_extended(guest.access[vmm_pagetable_id], GSIZE_TO_POINTER(gfn), NULL, &value))
        return VMI_FAILURE;
    *access = GPOINTER_TO_UINT(value);
    return VMI_SUCCESS;
}

// A kernel in the guest gives a frame back: Xen empties each view that has a page mapped to one in whose range it is
static void guest_gives_back(addr_t gfn)
{
    for (unsigned i = 0; i < GUEST_VIEWS; i++)
    {
        addr_t min = ~(addr_t)0, max = 0;
        GHashTableIter iter;
        gpointer key, value;
        g_hash_table_iter_init(&iter, guest.remap[i]);
        while (g_hash_table_iter_next(&iter, &key, &value))
        {
            min = MIN(min, GPOINTER_TO_SIZE(value));
            max = MAX(max, GPOINTER_TO_SIZE(value));
        }
        if (gfn < min || gfn > max)
            continue;
        g_hash_table_remove_all(guest.remap[i]);
        g_hash_table_remove_all(guest.access[i]);
    }
}

status_t vmi_register_event(vmi_instance_t vmi, vmi_event_t* event)
{
    if (event->type == VMI_EVENT_INTERRUPT)
        guest.int3 = event;
    return VMI_SUCCESS;
}

status_t vmi_clear_event(vmi_instance_t vmi, vmi_event_t* event, vmi_event_free_t free_routine)
{
    return VMI_SUCCESS;
}

status_t vmi_events_listen(vmi_instance_t vmi, uint32_t timeout)
{
    return VMI_SUCCESS;
}

int vmi_are_events_pending(vmi_instance_t vmi)
{
    return 0;
}

status_t vmi_events_set_parallel(vmi_instance_t vmi, bool enable)
{
    return VMI_SUCCESS;
}

status_t vmi_pause_vm(vmi_instance_t vmi)
{
    return VMI_SUCCESS;
}

status_t vmi_resume_vm(vmi_instance_t vmi)
{
    return VMI_SUCCESS;
}

status_t vmi_init(vmi_instance_t* vmi, vmi_mode_t mode, const void* domain, uint64_t init_flags,
    vmi_init_data_t* init_data, vmi_init_error_t* error)
{
    *vmi = (vmi_instance_t)&guest;
    return VMI_SUCCESS;
}

status_t vmi_destroy(vmi_instance_t vmi)
{
    return VMI_SUCCESS;
}

unsigned int vmi_get_num_vcpus(vmi_instance_t vmi)
{
    return 1;
}

addr_t vmi_get_max_physical_address(vmi_instance_t vmi)
{
    return (addr_t)GUEST_GFNS << 12;
}

void vmi_v2pcache_flush(vmi_instance_t vmi, addr_t pt)
{
}

void vmi_pidcache_flush(vmi_instance_t vmi)
{
}

void vmi_rvacache_flush(vmi_instance_t vmi)
{
}

void vmi_symcache_flush(vmi_instance_t vmi)
{
}

// ------------------------------------------------------------------ LibVMI: virtual memory

status_t vmi_read(vmi_instance_t vmi, const access_context_t* ctx, size_t count, void* buf, size_t* bytes_read)
{
    return va_read(ctx->addr, count, buf, bytes_read);
}

status_t vmi_read_8(vmi_instance_t vmi, const access_context_t* ctx, uint8_t* value)
{
    return va_read(ctx->addr, sizeof(*value), value, NULL);
}

status_t vmi_read_16(vmi_instance_t vmi, const access_context_t* ctx, uint16_t* value)
{
    return va_read(ctx->addr, sizeof(*value), value, NULL);
}

status_t vmi_read_32(vmi_instance_t vmi, const access_context_t* ctx, uint32_t* value)
{
    return va_read(ctx->addr, sizeof(*value), value, NULL);
}

status_t vmi_read_64(vmi_instance_t vmi, const access_context_t* ctx, uint64_t* value)
{
    return va_read(ctx->addr, sizeof(*value), value, NULL);
}

status_t vmi_read_addr(vmi_instance_t vmi, const access_context_t* ctx, addr_t* value)
{
    guest.dtb = ctx->dtb;
    return va_read(ctx->addr, sizeof(*value), value, NULL);
}

status_t vmi_read_8_va(vmi_instance_t vmi, addr_t vaddr, vmi_pid_t pid, uint8_t* value)
{
    return va_read(vaddr, sizeof(*value), value, NULL);
}

status_t vmi_read_32_va(vmi_instance_t vmi, addr_t vaddr, vmi_pid_t pid, uint32_t* value)
{
    return va_read(vaddr, sizeof(*value), value, NULL);
}

status_t vmi_read_addr_va(vmi_instance_t vmi, addr_t vaddr, vmi_pid_t pid, addr_t* value)
{
    return va_read(vaddr, sizeof(*value), value, NULL);
}

// By the guest's list of processes, in which none is
status_t vmi_pid_to_dtb(vmi_instance_t vmi, vmi_pid_t pid, addr_t* dtb)
{
    return VMI_FAILURE;
}

char* vmi_read_str(vmi_instance_t vmi, const access_context_t* ctx)
{
    GString* str = g_string_new(NULL);
    char page[VMI_PS_4KB];
    size_t n = 0;

    do
    {
        va_read(ctx->addr + str->len, sizeof(page), page, &n);
        g_string_append_len(str, page, strnlen(page, n));
    } while (n == sizeof(page) && !memchr(page, 0, n) && str->len < VMI_READ_STR_MAX);

    return g_string_free(str, !str->len && !n);
}

char* vmi_read_str_va(vmi_instance_t vmi, addr_t vaddr, vmi_pid_t pid)
{
    ACCESS_CONTEXT(ctx, .addr = vaddr);
    return vmi_read_str(vmi, &ctx);
}

unicode_string_t* vmi_read_unicode_str(vmi_instance_t vmi, const access_context_t* ctx)
{
    unicode_string_t* us = g_new0(unicode_string_t, 1);
    us->length = guest.unicode_length;
    us->contents = g_malloc0(us->length + 2);
    us->encoding = "UTF-16LE";
    va_read(ctx->addr, us->length, us->contents, NULL);
    return us;
}

status_t vmi_read_addr_ksym(vmi_instance_t vmi, const char* sym, addr_t* value)
{
    *value = guest.ksym;
    return VMI_SUCCESS;
}

// The one member a tested function asks the profile for itself
json_object* vmi_get_kernel_json(vmi_instance_t vmi)
{
    return NULL;
}

status_t vmi_get_struct_member_offset_from_json(vmi_instance_t vmi, json_object* json, const char* struct_name,
    const char* member, addr_t* offset)
{
    *offset = 0;
    return !strcmp(struct_name, "mm_struct") && !strcmp(member, "mmap") ? VMI_SUCCESS : VMI_FAILURE;
}

win_ver_t vmi_get_winver(vmi_instance_t vmi)
{
    return VMI_OS_WINDOWS_7;
}

// ------------------------------------------------------------------ xen_helper

bool xen_populate_physmap(xen_interface_t* xen, domid_t domID, xen_pfn_t* r)
{
    guest.populated++;
    g_hash_table_insert(guest.frames, GSIZE_TO_POINTER(*r), g_malloc0(VMI_PS_4KB));
    return true;
}

bool xen_decrease_reservation(xen_interface_t* xen, domid_t domID, xen_pfn_t* r)
{
    guest.populated--;
    return g_hash_table_remove(guest.frames, GSIZE_TO_POINTER(*r));
}

uint64_t xen_get_maxmemkb(xen_interface_t* xen, domid_t domID)
{
    return GUEST_GFNS * 4;
}

bool xen_set_maxmemkb(xen_interface_t* xen, domid_t domID, uint64_t mem)
{
    return true;
}

xen_domain_state_t xen_get_domain_state(xen_interface_t* xen, domid_t domID, int* shutdown_reason)
{
    return XEN_DOMAIN_RUNNING;
}

bool xen_pause(xen_interface_t* xen, domid_t domID)
{
    return true;
}

void xen_resume(xen_interface_t* xen, domid_t domID)
{
}

void xen_force_resume(xen_interface_t* xen, domid_t domID)
{
}

bool xen_set_altp2m_params(xen_interface_t* xen, domid_t domID)
{
    return true;
}

int xen_version(void)
{
    return 22;
}

xc_evtchn* xen_get_evtchn(xen_interface_t* xen)
{
    return NULL;
}

// Called by functions of the library that no test reaches: here because the linker takes xen_helper whole, or not at all
#define NOT_REACHED(type, name, ...) type name(__VA_ARGS__) { g_assert_not_reached(); }
NOT_REACHED(bool, xen_init_interface, xen_interface_t** xen)
NOT_REACHED(void, xen_free_interface, xen_interface_t* xen)
NOT_REACHED(bool, xen_get_dom_info, xen_interface_t* xen, const char* input, domid_t* domID, char** name)
NOT_REACHED(int, xen_get_evtchn_fd, xen_interface_t* xen)
NOT_REACHED(int, xen_send_qemu_monitor_command, xen_interface_t* xen, domid_t domID, const char* command_line, char** output)
NOT_REACHED(bool, xen_get_vcpu_ctx, xen_interface_t* xen, domid_t domID, unsigned int vcpu, vcpu_guest_context_any_t* regs)
NOT_REACHED(bool, xen_set_vcpu_ctx, xen_interface_t* xen, domid_t domID, unsigned int vcpu, vcpu_guest_context_any_t* regs)
NOT_REACHED(bool, xen_enable_ipt, xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
NOT_REACHED(bool, xen_get_ipt_offset, xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)
NOT_REACHED(bool, xen_set_ipt_option, xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t value)
NOT_REACHED(bool, xen_get_ipt_option, xen_interface_t* xen, domid_t domID, unsigned int vcpu, uint64_t key, uint64_t* value)
NOT_REACHED(bool, xen_disable_ipt, xen_interface_t* xen, domid_t domID, unsigned int vcpu, ipt_state_t* ipt_state)

#endif
