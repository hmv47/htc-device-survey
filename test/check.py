#!/usr/bin/env python3
# check.py REPORT EXPECT.json MODE: asserts on a report made from the mkroot.py tree.
# MODE: plain, stale (pgfs sum off by one), raw (--raw), open (--no-redact)
import json
import sys

sys.path.insert(0, sys.argv[0].rsplit("/", 2)[0] + "/tools")
from report2json import parse

text = open(sys.argv[1]).read()
want = json.load(open(sys.argv[2]))
mode = sys.argv[3]
r = parse(text)
bad = []


def ok(cond, what):
    if not cond:
        bad.append(what)


def has(section, key, part):
    v = r.get(section, {}).get(key)
    vs = v if isinstance(v, list) else [v]
    ok(any(x is not None and part in x for x in vs), "[%s] %s should hold %r, is %r" % (section, key, part, v))


secrets = ("TESTSERIAL01", "356938035643809", "00:11:22:33:44:55", "0123456789abcdef0123456789abcdef")
if mode == "open":
    ok("TESTSERIAL01" in text, "serial expected with --no-redact")
    has("survey", "redacted", "no")
else:
    for s in secrets:
        ok(s not in text, "identifier %s in the report" % s)
    has("props", "ro.serialno", "<redacted>")
    has("props", "ro.boot.btmacaddr", "<redacted>")
    has("props", "ro.note", "wifi <redacted> here")
    has("props", "ro.di", "<redacted>")
    has("props", "ro.bt.bdaddr_path", "/sys/module/fake/bdaddr")
    has("kernel", "cmdline", "androidboot.serialno=<redacted>")
    has("kernel", "cmdline", "androidboot.mid=0PXX10000")
ok("87654321" not in text, "SIM-lock line in the report")
ok("deadbeef" not in text and "15010044454144" not in text, "card serial or CID in the report")
ok("persist.radio" not in text, "property outside the list")

has("summary", "model", "Fake One (fake)")
has("summary", "firmware", "9.99.401.1")
has("summary", "security", "S-ON, LOCKED")
has("summary", "emmc", "MBG4GA")
has("summary", "emmc_user_wp", "US_PWR_WP_EN")
ok("security.words" not in r["images"] and "brand" not in r["device"], "left-out keys")
has("summary", "emmc_supply", "8921_l5 (msm_sdcc.1-sdc_vdd)")
has("images", "security.secure_flag", "3 (S-ON)")
has("images", "security.bl_magic", "00000000 (LOCKED)")
has("images", "security.partition", "mmcblk0p2 offset 0x8400 size 4096")
has("images", "security.checksum", "differs" if mode == "stale" else " true")
has("images", "mmcblk0p3/tz", "mbn ; ")
has("images", "mmcblk0p3/tz", "sha256 " + want["tz"])
has("images", "mmcblk0p3/tz.version", "hTCVer1.430.24.15")
has("images", "mmcblk0p3/tz.mentions", "emmc_wp_magic, simlock_magic")
has("images", "mmcblk0p3/tz.after", "blank")
has("images", "mmcblk0p3/tz.tag", "hTCVer9.99.1")
ok("mmcblk0p4/rpm.tag" not in r["images"], "tag where there is none")
has("images", "mmcblk0p1/sbl1", "sha256 " + want["sbl"])
has("images", "mmcblk0p4/rpm", "elf32")
has("images", "mmcblk0p4/rpm", "bytes %d sha256 %s" % (want["elf_len"], want["elf"]))
has("images", "mmcblk0p4/rpm.version", "QC_IMAGE_VERSION_STRING=RPM.BF.1.0-00001")
has("images", "mmcblk0p5/board_info.cid", "HTC__001")
has("images", "mmcblk0p8/boot", "signature in front no")
has("images", "mmcblk0p8/boot", "bytes %d sha256 %s ; with the 256 bytes after it sha256 %s"
    % (want["boot_len"], want["boot"], want["boot_plus"]))
has("partitions", "mmcblk0p2", "- ; ")
has("partitions", "mmcblk0p2", "; pgfs")
has("partitions", "mmcblk0p6", "mfg (proc-emmc)")
has("partitions", "mmcblk0p8", "boot (by-name)")
has("partitions", "mmcblk1p1", "removable card, not read")
has("partitions", "by-name", "/dev/block/platform/msm_sdcc.1/by-name")
has("emmc", "name", "MBG4GA")
has("emmc", "host", "mmc0 -> msm_sdcc.1")
has("emmc", "host.driver", "msm_sdcc")
has("emmc", "ext_csd.user_wp", "0x01 US_PWR_WP_EN")
has("emmc", "ext_csd.wp_group_bytes", "8388608")
has("emmc", "ext_csd.sec_count", "61071360")
has("emmc", "ext_csd.rev", "6")
has("emmc", "ext_csd.printed", "byte 511 first" if mode == "stale" else "byte 0 first")
has("emmc", "ios", "clock: 50000000 Hz")
ok("serial" not in r["emmc"] and "cid" not in r["emmc"], "card serial or cid key")
has("regulators", "emmc_supply", "8921_s4 (msm_sdcc.1-sdc_vdd_io)")
has("regulators", "regulator.2", "name 8921_l9 state enabled type voltage users 1 microvolts - consumers -")
has("regulators", "debugfs_consumer", "8921_l5 : msm_sdcc.1-sdc_vdd Y 2950000")
has("processes", "system_server", "pid 200 ppid 100 uid 1000 CapEff 0000001007897c20 context u:r:system_server:s0")
has("processes", "system_server", "sys_module yes")
has("processes", "zygote", "name main pid 100")
has("processes", "init", "context u:r:init:s0 exe /init")
has("processes", "root_process", "name mpdecision")
ok("kthreadd" not in str(r["processes"].get("root_process")), "kernel thread listed")
has("files", "/system/bin/app_process", "link to app_process32")
has("files", "/system/bin/app_process32", "names sigaction signal")
has("files", "/system/bin/run-as", "rwsr-x---")
has("files", "/system/bin/mpdecision", "sha256 " + want["mpdecision"])
has("files", "/system/xbin/su", "absent")
has("modules", "module", 'vermagic "3.4.10-gfake SMP preempt mod_unload ARMv7" module_layout 0x12345678 this_module 328')
has("kernel", "kallsyms.present", "scm_call")
has("kernel", "kallsyms.present", "secure_access_item")
has("kernel", "kallsyms.absent", "scm_flush_range")
has("kernel", "kallsyms.addresses", "shown")
has("kernel", "version", "3.4.10-gfake")
has("kernel", "/proc/sys/kernel/kptr_restrict", "2")
has("selinux", "/sys/fs/selinux/enforce", "1")
has("bootlog", "line", "EMMC_WP_MAGIC_2 type:7E")
has("bootlog", "line", "Boot/Recovery signature checking")
ok("raw" in r if mode == "raw" else "raw" not in r, "[raw] section presence")
if mode == "raw":
    has("raw", "mmcblk0p7", "blank")
    has("raw", "mmcblk0p6.040", "xxxxxxxxxxxxxxxxxxxxxxxx")
    has("raw", "mmcblk0p6.080", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")
    has("raw", "mmcblk0p6.000", "4d464721")
    ok(not any(k.startswith("mmcblk0p2") or k.startswith("mmcblk1") for k in r["raw"]), "raw dump of pgfs or the card")

for b in bad:
    print("FAIL", b)
print("%s: %s" % (mode, "all ok" if not bad else "%d failed" % len(bad)))
sys.exit(1 if bad else 0)
