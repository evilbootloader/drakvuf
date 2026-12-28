/*********************IMPORTANT DRAKVUF LICENSE TERMS***********************
 *                                                                         *
 * DRAKVUF (C) 2014-2024 Tamas K Lengyel.                                  *
 * Tamas K Lengyel is hereinafter referred to as the author.               *
 * This program is free software; you may redistribute and/or modify it    *
 * under the terms of the GNU General Public License as published by the   *
 * Free Software Foundation; Version 2 ("GPL"), BUT ONLY WITH ALL OF THE   *
 * CLARIFICATIONS AND EXCEPTIONS DESCRIBED HEREIN.  This guarantees your   *
 * right to use, modify, and redistribute this software under certain      *
 * conditions.  If you wish to embed DRAKVUF technology into proprietary   *
 * software, alternative licenses can be acquired from the author.         *
 *                                                                         *
 * Note that the GPL places important restrictions on "derivative works",  *
 * yet it does not provide a detailed definition of that term.  To avoid   *
 * misunderstandings, we interpret that term as broadly as copyright law   *
 * allows.  For example, we consider an application to constitute a        *
 * derivative work for the purpose of this license if it does any of the   *
 * following with any software or content covered by this license          *
 * ("Covered Software"):                                                   *
 *                                                                         *
 * o Integrates source code from Covered Software.                         *
 *                                                                         *
 * o Reads or includes copyrighted data files.                             *
 *                                                                         *
 * o Is designed specifically to execute Covered Software and parse the    *
 * results (as opposed to typical shell or execution-menu apps, which will *
 * execute anything you tell them to).                                     *
 *                                                                         *
 * o Includes Covered Software in a proprietary executable installer.  The *
 * installers produced by InstallShield are an example of this.  Including *
 * DRAKVUF with other software in compressed or archival form does not     *
 * trigger this provision, provided appropriate open source decompression  *
 * or de-archiving software is widely available for no charge.  For the    *
 * purposes of this license, an installer is considered to include Covered *
 * Software even if it actually retrieves a copy of Covered Software from  *
 * another source during runtime (such as by downloading it from the       *
 * Internet).                                                              *
 *                                                                         *
 * o Links (statically or dynamically) to a library which does any of the  *
 * above.                                                                  *
 *                                                                         *
 * o Executes a helper program, module, or script to do any of the above.  *
 *                                                                         *
 * This list is not exclusive, but is meant to clarify our interpretation  *
 * of derived works with some common examples.  Other people may interpret *
 * the plain GPL differently, so we consider this a special exception to   *
 * the GPL that we apply to Covered Software.  Works which meet any of     *
 * these conditions must conform to all of the terms of this license,      *
 * particularly including the GPL Section 3 requirements of providing      *
 * source code and allowing free redistribution of the work as a whole.    *
 *                                                                         *
 * Any redistribution of Covered Software, including any derived works,    *
 * must obey and carry forward all of the terms of this license, including *
 * obeying all GPL rules and restrictions.  For example, source code of    *
 * the whole work must be provided and free redistribution must be         *
 * allowed.  All GPL references to "this License", are to be treated as    *
 * including the terms and conditions of this license text as well.        *
 *                                                                         *
 * Because this license imposes special exceptions to the GPL, Covered     *
 * Work may not be combined (even as part of a larger work) with plain GPL *
 * software.  The terms, conditions, and exceptions of this license must   *
 * be included as well.  This license is incompatible with some other open *
 * source licenses as well.  In some cases we can relicense portions of    *
 * DRAKVUF or grant special permissions to use it in other open source     *
 * software.  Please contact tamas.k.lengyel@gmail.com with any such       *
 * requests.  Similarly, we don't incorporate incompatible open source     *
 * software into Covered Software without special permission from the      *
 * copyright holders.                                                      *
 *                                                                         *
 * If you have any questions about the licensing restrictions on using     *
 * DRAKVUF in other works, are happy to help.  As mentioned above,         *
 * alternative license can be requested from the author to integrate       *
 * DRAKVUF into proprietary applications and appliances.  Please email     *
 * tamas.k.lengyel@gmail.com for further information.                      *
 *                                                                         *
 * If you have received a written license agreement or contract for        *
 * Covered Software stating terms other than these, you may choose to use  *
 * and redistribute Covered Software under those terms instead of these.   *
 *                                                                         *
 * Source is provided to this software because we believe users have a     *
 * right to know exactly what a program is going to do before they run it. *
 * This also allows you to audit the software for security holes.          *
 *                                                                         *
 * Source code also allows you to port DRAKVUF to new platforms, fix bugs, *
 * and add new features.  You are highly encouraged to submit your changes *
 * on https://github.com/tklengyel/drakvuf, or by other methods.           *
 * By sending these changes, it is understood (unless you specify          *
 * otherwise) that you are offering unlimited, non-exclusive right to      *
 * reuse, modify, and relicense the code.  DRAKVUF will always be          *
 * available Open Source, but this is important because the inability to   *
 * relicense code has caused devastating problems for other Free Software  *
 * projects (such as KDE and NASM).                                        *
 * To specify special license conditions of your contributions, just say   *
 * so when you send them.                                                  *
 *                                                                         *
 * This program is distributed in the hope that it will be useful, but     *
 * WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the DRAKVUF   *
 * license file for more details (it's in a COPYING file included with     *
 * DRAKVUF, and also available from                                        *
 * https://github.com/tklengyel/drakvuf/COPYING)                           *
 *                                                                         *
 ***************************************************************************/

#ifndef DRAKMON_CRYPTO_H
#define DRAKMON_CRYPTO_H

#include <fstream>
#include <sstream>

#include <inttypes.h>
#include <assert.h>
#include <functional>
#include <vector>
#include <map>
#include <string>

#include "plugins.h"

// Magic value found in rsaenh.dll
// some internal pointers are xored with this mask, in a 32-bit process with its upper half
#define MAGIC_PTR_XOR_VALUE 0xE35A172CD96214A0

std::map < std::string, std::string > CryptGenKey_hook(drakvuf_t drakvuf, drakvuf_trap_info* info, const std::vector<uint64_t>& arguments);

// The structures behind a key handle, with the pointers of a 32 or a 64-bit process: cryptsp.dll's,
// then rsaenh.dll's. The same in both DLLs of Windows 10 22H2 and Windows 11 22H2 to 25H2.
template <typename ptr_t>
struct HCRYPTKEY_s
{
    ptr_t CPGenKey;
    ptr_t CPDeriveKey;
    ptr_t CPDestroyKey;
    ptr_t CPSetKeyParam;
    ptr_t CPGetKeyParam;
    ptr_t CPExportKey;
    ptr_t CPImportKey;
    ptr_t CPEncrypt;
    ptr_t CPDecrypt;
    ptr_t CPDuplicateKey;
    ptr_t hCryptProv;
    ptr_t magic;
};

template <typename ptr_t>
struct magic_s
{
    ptr_t key_data;
};

template <typename ptr_t>
struct key_data_s
{
    ptr_t unknown;
    uint32_t alg;
    uint32_t flags;
    uint32_t key_size;
    ptr_t key_bytes;
};

// Reads the calling process's memory, false when not all of it can be read
using crypto_reader = std::function<bool(uint64_t addr, void* buf, size_t size)>;

/*
 * The bytes of the key CryptGenKey made for `algid` and returned in *phkey: a session key, or for
 * a key pair its public key. Empty when the handle is another provider's or does not lead to a key
 * of that algorithm: no key rather than a wrong one.
 */
template <typename ptr_t>
std::vector<uint8_t> read_generated_key(const crypto_reader& read, uint64_t phkey, uint32_t algid)
{
    constexpr ptr_t MASK = MAGIC_PTR_XOR_VALUE >> (64 - 8 * sizeof(ptr_t));
    // The size is the guest's. The largest there is, a 16384-bit RSA public key, takes about 2 KiB
    constexpr uint32_t MAX_KEY_SIZE = 4096;

    // AT_KEYEXCHANGE and AT_SIGNATURE stand for CALG_RSA_KEYX and CALG_RSA_SIGN
    if (algid == 1)
        algid = 0xa400;
    else if (algid == 2)
        algid = 0x2400;

    ptr_t handle = 0;
    HCRYPTKEY_s<ptr_t> key;
    magic_s<ptr_t> magic;
    key_data_s<ptr_t> key_data;

    if (!read(phkey, &handle, sizeof(handle)) ||
        !read(handle, &key, sizeof(key)) ||
        !read(key.magic ^ MASK, &magic, sizeof(magic)) ||
        !read(magic.key_data, &key_data, sizeof(key_data)))
        return {};

    if (key_data.alg != algid || key_data.key_size > MAX_KEY_SIZE)
        return {};

    std::vector<uint8_t> key_bytes(key_data.key_size);
    if (!read(key_data.key_bytes, key_bytes.data(), key_bytes.size()))
        return {};
    return key_bytes;
}

// CryptGenKey
#define EXTRA_GENERATED_KEY "generated_key"

#endif
