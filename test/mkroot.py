#!/usr/bin/env python3
# mkroot.py DIR [MODE]: a made-up phone as a file tree, and DIR.expect.json with
# what the report must say about it. Nothing here comes from a real unit.
import hashlib
import json
import os
import struct
import sys
import zlib

root = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "plain"
stale = mode == "stale"
SERIAL, IMEI, MAC = "TESTSERIAL01", "356938035643809", "00:11:22:33:44:55"
expect = {}


def put(path, data, mode=None):
    p = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    if mode:
        os.chmod(p, mode)


def link(path, target):
    p = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    os.symlink(target, p)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def raw(d, c):
    d += b"\0" * (-len(d) % 4)
    return zlib.crc32(d, c ^ 0xffffffff) ^ 0xffffffff


# --- AES-128-CBC, for the second copy of the security record --------------
def sbox():
    s, p, q = [0x63] * 256, 1, 1
    while True:
        p ^= (p << 1 & 0xff) ^ (0x1b if p & 0x80 else 0)
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xff
        q ^= 0x09 if q & 0x80 else 0
        s[p] = 0x63 ^ q
        for n in range(1, 5):
            s[p] ^= (q << n | q >> 8 - n) & 0xff
        if p == 1:
            return s


S = sbox()


def xt(a):
    return (a << 1 ^ (0x1b if a & 0x80 else 0)) & 0xff


def cbc(key, iv, data):
    w, rc = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
    for i in range(4, 44):
        t = w[i - 1]
        if i % 4 == 0:
            t, rc = [S[t[1]] ^ rc, S[t[2]], S[t[3]], S[t[0]]], xt(rc)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    rk, out = [sum(w[i:i + 4], []) for i in range(0, 44, 4)], b""
    for at in range(0, len(data), 16):
        s = [a ^ b ^ k for a, b, k in zip(data[at:at + 16], iv, rk[0])]
        for r in range(1, 11):
            s = [S[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if r < 10:
                s = [s[i] ^ xt(s[i] ^ s[i // 4 * 4 + (i + 1) % 4]) ^ s[i // 4 * 4] ^ s[i // 4 * 4 + 1] ^ s[i // 4 * 4 + 2]
                     ^ s[i // 4 * 4 + 3] for i in range(16)]
            s = [a ^ b for a, b in zip(s, rk[r])]
        iv = bytes(s)
        out += iv
    return out


# FIPS-197, appendix C.1
assert cbc(bytes(range(16)), bytes(16), bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"


def pgfs(items):
    d = bytearray(0x400 * 33)
    d[0:28] = b"PGFS" + struct.pack("<IIIIII", 0, 32, 0, len(items), 0x20000, 0x400)
    for i, (name, group, first, last) in enumerate(items):
        e = 0x400 * (1 + i)
        d[e:e + len(name)] = name
        struct.pack_into("<IIII", d, e + 0x20, (last - first + 1) * 0x400, 0, 1, 3)
        d[e + 0x30:e + 0x36] = bytes((0, 0x80, group, first, group, last))
    return d


# --- partitions ---------------------------------------------------------
parts = {}

code = b"sbl code " * 300
sbl = struct.pack("<20I", 0x844bdcd1, 0x73d71034, 0x15, 0, 0, 0x50, 0x2a000000, len(code) + 0x120,
                  len(code), 0, 0x100, 0, 0x20, *([0] * 7)) + code + b"S" * 0x100 + b"C" * 0x20
parts[1] = ("sbl1", sbl + b"\0" * 4096)
expect["sbl"] = sha(sbl)

pg = bytearray(0x10000)
items = ((b"security", 0, 4), (b"simlock", 4, 6), (b"simunlock", 10, 4))
pg[0:28] = b"PGFS" + struct.pack("<IIIIII", 0, 32, 0, len(items), 0x20000, 0x400)
base = 33 * 0x400
for i, (name, first, blocks) in enumerate(items):
    data = bytearray(os.urandom(blocks * 0x400))
    if i == 0:
        data[0:8] = struct.pack("<II", 3, 0)
        data[0x20:0x24] = struct.pack("<I", zlib.crc32(data[:0x20]))
        record = bytes(data[:0x400])
    e = bytearray(0x400)
    e[0:len(name)] = name
    struct.pack_into("<IIII", e, 0x20, len(data), 0, 1, 3)
    e[0x30:0x36] = bytes((0, 0x80, 0, first, 0, first + blocks - 1))
    struct.pack_into("<I", e, 0x24, raw(bytes(e[:54]), raw(bytes(data), 0)) ^ stale)
    pg[0x400 + i * 0x400:0x800 + i * 0x400] = e
    pg[base + first * 0x400:base + first * 0x400 + len(data)] = data
parts[2] = (None, bytes(pg))

body = b"\0" * 64 + b"hTCVer1.430.24.15\0" + b"\0" * 9 + b"emmc_wp_magic\0simlock_magic\0 ro.di=\0" + b"ISLMMLSI" + os.urandom(3000)
body += b"\0" * (-len(body) % 4)
tz = struct.pack("<10I", 0x19, 3, 0, 0x2a000000, len(body) + 0x120, len(body), 0x2a000000 + len(body), 0x100,
                 0x2a000000 + len(body) + 0x100, 0x20) + body + b"S" * 0x100 + b"C" * 0x20
parts[3] = ("tz", tz + b"hTCVer9.99.1\0" + b"\xff" * 2048)
expect["tz"] = sha(tz)

seg = b"QC_IMAGE_VERSION_STRING=RPM.BF.1.0-00001\0" + os.urandom(0x2000 - 41)
elf = bytearray(0x1000)
elf[0:16] = b"\x7fELF\x01\x01\x01" + b"\0" * 9
struct.pack_into("<HHIIIIIHHHHHH", elf, 16, 2, 40, 1, 0x100000, 52, 0, 0, 52, 32, 1, 40, 0, 0)
struct.pack_into("<8I", elf, 52, 1, 0x1000, 0x100000, 0x100000, len(seg), len(seg), 5, 0x1000)
elf = bytes(elf) + seg
parts[4] = ("rpm", elf + b"\0" * 4096)
expect["elf"] = sha(elf)
expect["elf_len"] = len(elf)

parts[5] = ("board_info", (b"HTC-BOARD-INFO!@" + b"\0" * 4 + b"HTC__001").ljust(16384, b"\0"))
mfg = bytearray(os.urandom(16384))
mfg[0:4] = b"MFG!"
mfg[0x40:0x40 + len(SERIAL)] = SERIAL.encode()
mfg[0x80:0x80 + len(IMEI)] = IMEI.encode()
parts[6] = ("mfg", bytes(mfg))
parts[7] = ("misc", b"\0" * 16384)

# the second copy, where the HTC 10 Lifestyle has it. plain: the same; stale: another level and
# lock word; raw: blank, as on the M9; open: something the key does not open
copy = bytearray(record)
if stale:
    copy[0:8] = struct.pack("<I4s", 0, b"HTCU")
    copy[0x20:0x24] = struct.pack("<I", zlib.crc32(copy[:0x20]))
# key bytes 7 and 13 belong to a chip; these are made up
sealed = cbc(bytes.fromhex("e3e084ea033871a768feafeea4311045"), bytes.fromhex("1f13060ecdfe3d948e4ef32b641a8db0"), copy)
if mode == "raw":
    sealed = bytes(0x400)
if mode == "open":
    sealed = os.urandom(0x400)
pg2 = pgfs(((b"tamper", 0x20, 0, 0), (b"sec_recovery", 0x20, 1, 4)))
parts[9] = (None, bytes(pg2).ljust(0x408800, b"\0") + sealed + b"\0" * 0x1000)

kernel, ramdisk = os.urandom(5000), os.urandom(3000)
hdr = bytearray(2048)
hdr[0:8] = b"ANDROID!"
struct.pack_into("<10I", hdr, 8, len(kernel), 0x80608000, len(ramdisk), 0x82000000, 0, 0x81500000, 0x80600100, 2048, 0, 0)
hdr[48:52] = b"fake"
hdr[64:64 + 22] = b"console=none user_debug=31"[:22]
boot = bytes(hdr) + kernel.ljust(6144, b"\0") + ramdisk.ljust(4096, b"\0")
trailer = os.urandom(256)
parts[8] = ("boot", boot + trailer + b"\0" * 8192)
expect["boot"] = sha(boot)
expect["boot_len"] = len(boot)
expect["boot_plus"] = sha(boot + trailer)

table = "major minor  #blocks  name\n\n 179        0   30535680 mmcblk0\n"
emmc = "dev:        size     erasesize name\n"
start = 1
for n, (name, data) in sorted(parts.items()):
    put("/dev/block/mmcblk0p%d" % n, data)
    sectors = len(data) // 512
    table += " 179 %8d %10d mmcblk0p%d\n" % (n, sectors // 2, n)
    put("/sys/class/block/mmcblk0p%d/start" % n, "%d\n" % start)
    put("/sys/class/block/mmcblk0p%d/size" % n, "%d\n" % sectors)
    start += sectors
    # the security partitions have no name in this list, as on the M7
    if name in ("board_info", "mfg", "misc"):
        emmc += 'mmcblk0p%d: %08x 00000200 "%s"\n' % (n, sectors, name)
table += " 179       32   15558144 mmcblk1\n 179       33      16384 mmcblk1p1\n"
put("/dev/block/mmcblk1p1", b"\xeb\x3c\x90MSDOS5.0".ljust(16384, b"\0"))
put("/sys/class/block/mmcblk1p1/start", "8192\n")
put("/sys/class/block/mmcblk1p1/size", "32\n")
put("/proc/partitions", table)
put("/proc/emmc", emmc)
link("/dev/block/platform/msm_sdcc.1/by-name/boot", "../../../mmcblk0p8")
link("/dev/block/platform/msm_sdcc.1/by-name/tz", "../../../mmcblk0p3")
link("/dev/block/platform/msm_sdcc.1/by-name/rpm", "../../../mmcblk0p4")
link("/dev/block/platform/msm_sdcc.1/by-name/sbl1", "../../../mmcblk0p1")

# --- eMMC and its supply --------------------------------------------------
card = "/sys/devices/msm_sdcc.1/mmc_host/mmc0/mmc0:0001/"
# ERASE_GRP_SIZE, ERASE_GRP_MULT, WP_GRP_SIZE, WP_GRP_ENABLE, WRITE_BL_LEN, TMP_WRITE_PROTECT
csd = 0xd0 << 120 | 31 << 42 | 15 << 37 | 7 << 32 | 1 << 31 | 9 << 22 | 1 << 12
for k, v in (("name", "MBG4GA"), ("manfid", "0x000015"), ("oemid", "0x0100"), ("date", "09/2013"),
             ("fwrev", "0x0"), ("hwrev", "0x0"), ("csd", "%032x" % csd), ("type", "MMC"), ("serial", "0xdeadbeef"), ("cid", "15010044454144")):
    put(card + k, v + "\n")
put("/sys/block/mmcblk0/size", "61071360\n")
link("/sys/block/mmcblk0/device", "../../devices/msm_sdcc.1/mmc_host/mmc0/mmc0:0001")
put("/sys/devices/msm_sdcc.3/mmc_host/mmc1/mmc1:aaaa/type", "SD\n")
link("/sys/block/mmcblk1/device", "../../devices/msm_sdcc.3/mmc_host/mmc1/mmc1:aaaa")
link("/sys/class/mmc_host/mmc0", "../../devices/msm_sdcc.1/mmc_host/mmc0")
link("/sys/devices/msm_sdcc.1/mmc_host/mmc0/device", "../../../msm_sdcc.1")
put("/sys/bus/platform/drivers/msm_sdcc/bind", "")
link("/sys/devices/msm_sdcc.1/driver", "../../bus/platform/drivers/msm_sdcc")
put("/sys/devices/msm_sdcc.1/uevent", "DRIVER=msm_sdcc\nMODALIAS=platform:msm_sdcc\n")
ext = bytearray(512)
ext[192], ext[171], ext[173], ext[162], ext[175], ext[179], ext[221], ext[224] = 6, 0x01, 0, 1, 1, 0, 16, 1
ext[196], ext[504] = 0x17, 1
ext[59], ext[174], ext[160], ext[223], ext[254:262] = 1, 5, 7, 2, bytes(range(1, 9))
struct.pack_into("<I", ext, 212, 61071360)
# 3.4 kernels print the last byte first
put("/sys/kernel/debug/mmc0/mmc0:0001/ext_csd", (ext[::-1] if stale else ext).hex() + "\n")
put("/sys/kernel/debug/mmc0/ios", "clock:\t\t50000000 Hz\nvdd:\t\t18 (3.0 ~ 3.1 V)\n")
for n, (name, consumer) in enumerate((("8921_l5", "msm_sdcc.1-sdc_vdd"), ("8921_s4", "msm_sdcc.1-sdc_vdd_io"),
                                      ("8921_l9", None))):
    d = "/sys/devices/platform/reg/regulator/regulator.%d/" % n
    for k, v in (("name", name), ("state", "enabled"), ("type", "voltage"), ("num_users", "1")):
        put(d + k, v + "\n")
    if n != 2:
        put(d + "microvolts", "2950000\n")
    if consumer:
        link(d + consumer, "../../../../msm_sdcc.1")
    link("/sys/class/regulator/regulator.%d" % n, "../../devices/platform/reg/regulator/regulator.%d" % n)
    put("/sys/kernel/debug/regulator/%s/consumers" % name,
        "Device-Supply EN Min_uV Max_uV load_uA\n%s Y 2950000 2950000 0\n" % (consumer or "other-thing"))

# --- kernel, processes, files ---------------------------------------------
put("/proc/version", "Linux version 3.4.10-gfake (builder@host) (gcc version 4.7 (GCC) ) #1 SMP PREEMPT Thu Jan 1 00:00:00 UTC 2015\n")
put("/proc/cmdline", "console=none androidboot.serialno=%s androidboot.mid=0PXX10000 imei=%s androidboot.bootloader=1.00.0000\n" % (SERIAL, IMEI))
put("/proc/kallsyms", "c0001000 T scm_call\nc0002000 T secure_access_item\nc0003000 t mmc_reinit_card\nc0004000 T printk\nc0005000 T msm_restart\n")
put("/proc/sys/kernel/modules_disabled", "0\n")
put("/sys/module/scm_htc/parameters/security_level", "VALUE-NOT-READ\n")
put("/sys/module/scm_htc/parameters/security_wp_magic", "VALUE-NOT-READ\n")
put("/proc/sys/kernel/kptr_restrict", "2\n")
put("/proc/cpuinfo", "Processor\t: ARMv7 Processor rev 0 (v7l)\nHardware\t: fake\nSerial\t\t: 0000%s\n" % SERIAL)
put("/proc/meminfo", "MemTotal:        1893708 kB\n")
put("/sys/fs/selinux/enforce", "1")
put("/sys/fs/selinux/policyvers", "26")
for pid, name, ppid, uid, cap, exe, ctx in (
        (1, "init", 0, 0, "ffffffffffffffff", "/init", "u:r:init:s0"),
        (2, "kthreadd", 0, 0, "ffffffffffffffff", None, "u:r:kernel:s0"),
        (100, "main", 1, 0, "ffffffffffffffff", "/system/bin/app_process32", "u:r:zygote:s0"),
        (200, "system_server", 100, 1000, "0000001007897c20", "/system/bin/app_process32", "u:r:system_server:s0"),
        (300, "mpdecision", 1, 0, "ffffffffffffffff", "/system/bin/mpdecision", "u:r:mpdecision:s0"),
        (400, "com.example", 100, 10050, "0000000000000000", "/system/bin/app_process32", "u:r:untrusted_app:s0")):
    put("/proc/%d/status" % pid, "Name:\t%s\nState:\tS (sleeping)\nPid:\t%d\nPPid:\t%d\nUid:\t%d\t%d\t%d\t%d\nCapEff:\t%s\n"
        % (name, pid, ppid, uid, uid, uid, uid, cap))
    put("/proc/%d/attr/current" % pid, ctx + "\0")
    if exe:
        link("/proc/%d/exe" % pid, exe)
put("/system/bin/app_process32", b"\x7fELF" + os.urandom(100) + b"\0sigaction\0signal\0" + os.urandom(100), 0o755)
link("/system/bin/app_process", "app_process32")
put("/system/bin/run-as", os.urandom(64), 0o4750)
mp = os.urandom(200)
put("/system/bin/mpdecision", mp, 0o755)
expect["mpdecision"] = sha(mp)

shstr = b"\0.modinfo\0__versions\0.gnu.linkonce.this_module\0.shstrtab\0"
modinfo = b"license=GPL\0vermagic=3.4.10-gfake SMP preempt mod_unload ARMv7 \0"
versions = struct.pack("<I", 0x12345678) + b"module_layout".ljust(60, b"\0")
ko = bytearray(52)
blobs = [(1, modinfo), (10, versions), (21, b"\0" * 0x148), (47, shstr)]
off = 52
heads = [bytes(40)]
for name, blob in blobs:
    heads.append(struct.pack("<10I", name, 1, 0, 0, off, len(blob), 0, 0, 1, 0))
    ko += blob
    off += len(blob)
ko[0:16] = b"\x7fELF\x01\x01\x01" + b"\0" * 9
struct.pack_into("<HHIIIIIHHHHHH", ko, 16, 1, 40, 1, 0, 0, off, 0, 52, 0, 0, 40, len(heads), 4)
put("/system/lib/modules/fake.ko", bytes(ko) + b"".join(heads))

put("/system/build.prop", "\n".join((
    "# made up", "ro.product.model=Fake One", "ro.product.device=fake", "ro.product.manufacturer=HTC",
    "ro.build.version.release=5.0.2", "ro.build.version.sdk=21", "ro.aa.romver=9.99.401.1", "ro.mid=0PXX10000",
    "ro.cid=HTC__001", "ro.bootloader=1.00.0000", "ro.board.platform=msm8960", "ro.hardware=fake",
    "ro.serialno=" + SERIAL, "ro.boot.btmacaddr=" + MAC, "ro.build.fingerprint=htc/fake/fake:5.0.2/LRX22G/1.1:user/release-keys",
    "persist.radio.something=1", "ro.note=wifi " + MAC + " here",
    "ro.di=0123456789abcdef0123456789abcdef", "ro.bt.bdaddr_path=/sys/module/fake/bdaddr")) + "\n")
put("/proc/last_kmsg", "\n".join((
    "[HBOOT] EMMC_WP_MAGIC_2 type:7E", "[HBOOT] read_simlock_password 87654321 secure_flag",
    "[HBOOT] secure_flag 3", "[HBOOT] write protect on, serial " + SERIAL, "<6>[ 0.0] unrelated line",
    "[HBOOT] keycard exist, reboot & unprotect emmc", "[HBOOT] keycard exist 11112222, unprotect emmc, key 33334444",
    "<0>[ 9.0] Restarting by watchdog", "[HBOOT] Boot/Recovery signature checking...")) + "\n")

json.dump(expect, open(root.rstrip("/") + ".expect.json", "w"))
