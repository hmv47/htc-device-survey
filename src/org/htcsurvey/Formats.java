package org.htcsurvey;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/** The on-disk formats the report describes. Parsing only; no I/O. */
final class Formats {
    private Formats() { }

    static long u32(byte[] b, int o) {
        return (b[o] & 0xffL) | (b[o + 1] & 0xffL) << 8 | (b[o + 2] & 0xffL) << 16 | (b[o + 3] & 0xffL) << 24;
    }

    static int u16(byte[] b, int o) {
        return (b[o] & 0xff) | (b[o + 1] & 0xff) << 8;
    }

    static long u64(byte[] b, int o) {
        return u32(b, o) | u32(b, o + 4) << 32;
    }

    static String latin1(byte[] b, int off, int len) {
        char[] c = new char[len];
        for (int i = 0; i < len; i++) c[i] = (char) (b[off + i] & 0xff);
        return new String(c);
    }

    static String cstr(byte[] b, int off, int max) {
        int n = 0;
        while (n < max && off + n < b.length && b[off + n] != 0) n++;
        return latin1(b, off, n);
    }

    static String hex(byte[] b, int off, int len) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < len; i++) sb.append(String.format(Locale.US, "%02x", b[off + i] & 0xff));
        return sb.toString();
    }

    static String hex32(long v) {
        return String.format(Locale.US, "%08x", v & 0xffffffffL);
    }

    static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static String sha256(byte[] b, int off, int len) {
        MessageDigest md = sha256();
        md.update(b, off, len);
        byte[] d = md.digest();
        return hex(d, 0, d.length);
    }

    static int find(byte[] hay, int from, int to, byte[] needle) {
        outer:
        for (int i = from; i + needle.length <= to; i++) {
            if (hay[i] != needle[0]) continue;
            for (int j = 1; j < needle.length; j++) if (hay[i + j] != needle[j]) continue outer;
            return i;
        }
        return -1;
    }

    static byte[] ascii(String s) {
        byte[] b = new byte[s.length()];
        for (int i = 0; i < b.length; i++) b[i] = (byte) s.charAt(i);
        return b;
    }

    static boolean has(byte[] hay, String needle) {
        return find(hay, 0, hay.length, ascii(needle)) >= 0;
    }

    /** Printable runs that go on for at least three characters after one of the keys, without repeats. */
    static List<String> strings(byte[] b, String[] keys, int max) {
        List<String> out = new ArrayList<String>();
        for (String k : keys) {
            byte[] n = ascii(k);
            int at = 0;
            while (out.size() < max && (at = find(b, at, b.length, n)) >= 0) {
                int s = at, e = at + n.length;
                while (s > 0 && printable(b[s - 1]) && at - s < 48) s--;
                while (e < b.length && printable(b[e]) && e - at < 96) e++;
                String str = latin1(b, s, e - s).trim();
                // a bare key is a format string or a name in the code, not a version
                if (e - at - n.length >= 3 && !out.contains(str)) out.add(str);
                at = e;
            }
        }
        return out;
    }

    /** The printable run that starts at off, at most max long. */
    static String run(byte[] b, int off, int max) {
        int e = off;
        while (e < b.length && e - off < max && printable(b[e])) e++;
        return latin1(b, off, e - off);
    }

    private static boolean printable(byte c) {
        return c >= 0x20 && c < 0x7f;
    }

    /* ------------------------------------------------------------ CRC */

    private static final int[] CRC = new int[256];
    static {
        for (int i = 0; i < 256; i++) {
            int c = i;
            for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
            CRC[i] = c;
        }
    }

    /** CRC-32 as HTC's pgfs code runs it: no inversions, input zero-padded to 4 bytes. */
    static int crcRaw(byte[] d, int off, int len, int c) {
        for (int i = 0; i < len; i++) c = CRC[(c ^ d[off + i]) & 0xff] ^ (c >>> 8);
        for (int i = len; i % 4 != 0; i++) c = CRC[c & 0xff] ^ (c >>> 8);
        return c;
    }

    /* ------------------------------------------------ security record */

    /** The record: level, lock word, more words, and at 0x20 the CRC-32 of the 32 bytes before it. */
    static final int RECORD = 0x400;

    static boolean recordCrc(byte[] r) {
        CRC32 c = new CRC32();
        c.update(r, 0, 0x20);
        return c.getValue() == u32(r, 0x20);
    }

    /**
     * Key and IV of the second copy of the record, as the bootloader of the HTC 10
     * Lifestyle (2.22.401.13) makes them: AES-128-CBC, the same on every such phone but
     * for key bytes 7 and 13, which come from a fuse of the chip and are 0 here.
     */
    private static final int[] COPY_KEY = {
        0xe3, 0xe0, 0x84, 0xea, 0x03, 0x38, 0x71, 0, 0x68, 0xfe, 0xaf, 0xee, 0xa4, 0, 0x10, 0x45 };
    private static final int[] COPY_IV = {
        0x1f, 0x13, 0x06, 0x0e, 0xcd, 0xfe, 0x3d, 0x94, 0x8e, 0x4e, 0xf3, 0x2b, 0x64, 0x1a, 0x8d, 0xb0 };

    /**
     * The second copy in plain, or null when it does not open with this key. The two
     * bytes of the chip are found by trying: only the right pair leaves a good CRC.
     * They are not given out, because they belong to the one phone.
     */
    static byte[] openCopy(byte[] sealed) throws GeneralSecurityException {
        byte[] key = new byte[16], found = null;
        for (int i = 0; i < 16; i++) key[i] = (byte) COPY_KEY[i];
        Cipher aes = Cipher.getInstance("AES/ECB/NoPadding");
        int hits = 0;
        for (int pair = 0; pair < 0x10000; pair++) {
            key[7] = (byte) (pair >> 8);
            key[13] = (byte) pair;
            if (recordCrc(cbc(aes, key, sealed, 48))) { found = key.clone(); hits++; }
        }
        return hits == 1 ? cbc(aes, found, sealed, RECORD) : null;
    }

    private static byte[] cbc(Cipher aes, byte[] key, byte[] in, int len) throws GeneralSecurityException {
        aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"));
        byte[] out = aes.doFinal(in, 0, len);
        for (int i = 0; i < len; i++) out[i] ^= i < 16 ? (byte) COPY_IV[i] : in[i - 16];
        return out;
    }

    static String level(long v) {
        return v == 0 ? "S-OFF" : v == 3 ? "S-ON" : v == 1 ? "S-ENG" : v == 2 ? "S-DEB" : "unexpected value";
    }

    static String lock(long v) {
        return v == 0x55435448L ? "UNLOCKED" : v == 0x4c435448L ? "RELOCKED" : v == 0 ? "LOCKED" : "unexpected value";
    }

    /* ----------------------------------------------------- boot images */

    /** What the first bytes of a partition say it holds. */
    static final class Image {
        String kind;        // mbn, sbl, elf32, elf64, android, pgfs, board_info, or null
        long length = -1;   // bytes the header accounts for, -1 unknown
        long sigPrefix;     // bytes in front of an Android image
        String detail = "";
    }

    static Image classify(byte[] h) {
        Image im = new Image();
        if (h == null || h.length < 0x60) return im;
        if (u32(h, 0) == 0x53464750L) {
            im.kind = "pgfs";
        } else if (cstr(h, 0, 16).equals("HTC-BOARD-INFO!@")) {
            im.kind = "board_info";
        } else if (h[0] == 0x7f && h[1] == 'E' && h[2] == 'L' && h[3] == 'F' && (h[4] == 1 || h[4] == 2)) {
            im.kind = h[4] == 1 ? "elf32" : "elf64";
            im.detail = "machine " + u16(h, 18) + " entry " + (h[4] == 1 ? hex32(u32(h, 24))
                    : String.format(Locale.US, "%x", u64(h, 24)));
        } else if (cstr(h, 0, 8).equals("ANDROID!")) {
            android(h, 0, im);
        } else if (h.length >= 0x100 + 0x260 && cstr(h, 0x100, 8).equals("ANDROID!")) {
            android(h, 0x100, im);
        } else if (u32(h, 0) == 0x844bdcd1L && u32(h, 4) == 0x73d71034L) {
            long size = u32(h, 0x1c), code = u32(h, 0x20), sig = u32(h, 0x28), cert = u32(h, 0x30);
            if (size != 0 && size == code + sig + cert) {
                im.kind = "sbl";
                im.length = 80 + size;
                im.detail = "id " + u32(h, 8) + " load " + hex32(u32(h, 0x18)) + " code " + code
                        + " sig " + sig + " cert " + cert;
            }
        } else if (u32(h, 4) == 3) {
            long size = u32(h, 0x10), code = u32(h, 0x14), sig = u32(h, 0x1c), cert = u32(h, 0x24);
            if (size != 0 && code != 0 && size == code + sig + cert) {
                im.kind = "mbn";
                im.length = 0x28 + size;
                im.detail = "id " + u32(h, 0) + " load " + hex32(u32(h, 0xc)) + " code " + code
                        + " sig " + sig + " cert " + cert;
            }
        }
        return im;
    }

    private static void android(byte[] h, int at, Image im) {
        long kernel = u32(h, at + 8), ramdisk = u32(h, at + 16), second = u32(h, at + 24);
        long page = u32(h, at + 36), dt = u32(h, at + 40);
        if (page < 512 || page > 65536 || (page & (page - 1)) != 0) return;
        // the word after the page size is a device-tree size on these phones; newer
        // headers keep a small version number there
        if (dt < 16) dt = 0;
        im.kind = "android";
        im.sigPrefix = at;
        im.length = page + up(kernel, page) + up(ramdisk, page) + up(second, page) + up(dt, page);
        im.detail = "kernel " + kernel + " ramdisk " + ramdisk + " second " + second + " dt " + dt
                + " page " + page + " name \"" + cstr(h, at + 48, 16) + "\" cmdline \"" + cstr(h, at + 64, 512) + "\"";
    }

    private static long up(long n, long page) {
        return (n + page - 1) / page * page;
    }

    /** End of the last segment of an ELF, from its complete program header table. */
    static long elfEnd(byte[] b) {
        boolean w = b[4] == 2;
        long phoff = w ? u64(b, 0x20) : u32(b, 0x1c);
        int entsize = u16(b, w ? 0x36 : 0x2a), num = u16(b, w ? 0x38 : 0x2c);
        if (num == 0 || num > 64 || phoff + (long) num * entsize > b.length) return -1;
        long end = 0;
        for (int i = 0; i < num; i++) {
            int p = (int) phoff + i * entsize;
            long off = w ? u64(b, p + 8) : u32(b, p + 4);
            long filesz = w ? u64(b, p + 32) : u32(b, p + 16);
            end = Math.max(end, off + filesz);
        }
        return end;
    }

    /* ------------------------------------------------- kernel modules */

    static final class Module {
        String vermagic;
        String layoutCrc;
        long thisModule = -1;
    }

    static Module module(byte[] b) {
        Module m = new Module();
        if (b.length < 0x40 || b[0] != 0x7f || b[1] != 'E') return m;
        boolean w = b[4] == 2;
        int v = find(b, 0, b.length, ascii("vermagic="));
        if (v >= 0) m.vermagic = cstr(b, v + 9, 200).trim();
        // __versions: { unsigned long crc; char name[] }, the name zero-filled;
        // the symbol table has the same string with other strings around it
        byte[] ml = ascii("module_layout\0");
        int back = w ? 8 : 4;
        for (int l = find(b, back, b.length, ml); l >= 0; l = find(b, l + 1, b.length, ml)) {
            int z = l + ml.length;
            while (z < b.length && z < l + 40 && b[z] == 0) z++;
            if (z == l + 40) {
                m.layoutCrc = "0x" + hex32(u32(b, l - back));
                break;
            }
        }
        try {
            long shoff = w ? u64(b, 0x28) : u32(b, 0x20);
            int entsize = u16(b, w ? 0x3a : 0x2e), num = u16(b, w ? 0x3c : 0x30), strndx = u16(b, w ? 0x3e : 0x32);
            if (shoff + (long) num * entsize <= b.length && strndx < num) {
                int s = (int) shoff + strndx * entsize;
                long stroff = w ? u64(b, s + 0x18) : u32(b, s + 0x10);
                for (int i = 0; i < num; i++) {
                    int p = (int) shoff + i * entsize;
                    String name = cstr(b, (int) (stroff + u32(b, p)), 40);
                    if (name.equals(".gnu.linkonce.this_module"))
                        m.thisModule = w ? u64(b, p + 0x20) : u32(b, p + 0x14);
                }
            }
        } catch (RuntimeException e) {
            // a truncated or odd module: the two strings above are still good
        }
        return m;
    }

    /* ---------------------------------------------------------- eMMC */

    /** debugfs prints EXT_CSD as 1024 hex digits; 3.4 kernels print byte 511 first. */
    static byte[] extCsd(String hex) {
        if (hex == null) return null;
        hex = hex.trim();
        if (hex.length() < 1024) return null;
        byte[] b = new byte[512];
        try {
            for (int i = 0; i < 512; i++) b[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        } catch (NumberFormatException e) {
            return null;
        }
        if (extCsdSane(b)) return b;
        byte[] r = new byte[512];
        for (int i = 0; i < 512; i++) r[i] = b[511 - i];
        return extCsdSane(r) ? r : b;
    }

    /**
     * USER_WP, byte 171. Bits 2 and 3 are the two that make HTC's bootloader give up
     * with "Power on protection is disabled".
     */
    static String userWp(int v) {
        return String.format(Locale.US, "0x%02x", v) + ((v & 1) != 0 ? " US_PWR_WP_EN" : "")
                + ((v & 4) != 0 ? " US_PERM_WP_EN" : "") + ((v & 8) != 0 ? " US_PWR_WP_DIS" : "")
                + ((v & 0x10) != 0 ? " US_PERM_WP_DIS" : "") + ((v & 0x40) != 0 ? " CD_PERM_WP_DIS" : "")
                + ((v & 0x80) != 0 ? " PERM_PSWD_DIS" : "");
    }

    /** BOOT_WP, byte 173: the same idea for the boot partitions, with other bits. */
    static String bootWp(int v) {
        return String.format(Locale.US, "0x%02x", v) + ((v & 1) != 0 ? " B_PWR_WP_EN" : "")
                + ((v & 4) != 0 ? " B_PERM_WP_EN" : "") + ((v & 0x10) != 0 ? " B_PERM_WP_DIS" : "")
                + ((v & 0x40) != 0 ? " B_PWR_WP_DIS" : "");
    }

    /** A field of the card's CSD register, which sysfs prints as 32 hex digits, bit 127 first. */
    static int csdBits(String csd, int low, int count) {
        int v = 0;
        for (int b = low + count - 1; b >= low; b--)
            v = v << 1 | Character.digit(csd.charAt(31 - b / 4), 16) >> (b % 4) & 1;
        return v;
    }

    /** ERASE_GRP_SIZE and ERASE_GRP_MULT count write blocks. */
    static long csdEraseGroup(String csd) {
        return (csdBits(csd, 42, 5) + 1L) * (csdBits(csd, 37, 5) + 1) << csdBits(csd, 22, 4);
    }

    /** A revision, a card type, a size, and the standard command set in S_CMD_SET. */
    static boolean extCsdSane(byte[] b) {
        return (b[192] & 0xff) <= 9 && b[196] != 0 && u32(b, 212) != 0 && (b[504] & 1) != 0;
    }

    /** Whether extCsd() had to turn the digits round. */
    static String extCsdOrder(String hex, byte[] parsed) {
        if (!extCsdSane(parsed)) return "unsure, the values fit neither byte order";
        return Integer.parseInt(hex.trim().substring(2 * 192, 2 * 192 + 2), 16) == (parsed[192] & 0xff)
                && Integer.parseInt(hex.trim().substring(2 * 196, 2 * 196 + 2), 16) == (parsed[196] & 0xff)
                ? "byte 0 first" : "byte 511 first, turned round";
    }
}
