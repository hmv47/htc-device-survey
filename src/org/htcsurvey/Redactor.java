package org.htcsurvey;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Keeps what identifies one unit or its owner out of the report. */
final class Redactor {
    static final String MARK = "<redacted>";

    private static final Pattern KEY = Pattern.compile(
            "(?i)serial|imei|meid|imsi|iccid|mac|bdaddr|bt[._]?addr|address|hostname|barcode"
            + "|android_?id|device_?id|\\.sn$|\\.di$|\\besn\\b|msisdn|phone_?number|line1");
    // a key that names where an address is kept holds none
    private static final Pattern PLAIN = Pattern.compile("(?i)_path$");
    private static final Pattern DIGITS = Pattern.compile("(?<![0-9A-Za-z])[0-9]{14,20}(?![0-9A-Za-z])");
    private static final Pattern MAC = Pattern.compile("(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:])");

    private final List<String> secrets = new ArrayList<String>();
    final boolean on;

    Redactor(boolean on) { this.on = on; }

    /** A value that must not appear anywhere, whatever key it turns up under. */
    void learn(String v) {
        if (v == null) return;
        v = v.trim();
        if (v.length() >= 6 && !v.equalsIgnoreCase("unknown") && !secrets.contains(v)) secrets.add(v);
    }

    boolean sensitive(String key) {
        return on && KEY.matcher(key).find() && !PLAIN.matcher(key).find();
    }

    String value(String key, String v) {
        if (v == null || v.length() == 0) return v;
        return sensitive(key) ? MARK : text(v);
    }

    /** Free text: known values, long digit runs (IMEI, ICCID), MAC addresses. */
    String text(String s) {
        if (!on || s == null) return s;
        s = known(s);
        s = DIGITS.matcher(s).replaceAll(MARK);
        return MAC.matcher(s).replaceAll(MARK);
    }

    /** Only the values learnt: safe on text that holds hashes. */
    String known(String s) {
        if (!on || s == null) return s;
        for (String k : secrets) s = s.replace(k, MARK);
        return s;
    }

    /** key=value words of a kernel command line. */
    String cmdline(String s) {
        if (!on || s == null) return s;
        StringBuilder sb = new StringBuilder();
        for (String w : s.trim().split("\\s+")) {
            int eq = w.indexOf('=');
            if (sb.length() > 0) sb.append(' ');
            if (eq > 0 && sensitive(w.substring(0, eq))) sb.append(w, 0, eq + 1).append(MARK);
            else sb.append(text(w));
        }
        return sb.toString();
    }

    /** Marks, in raw bytes, the learnt values (ASCII and UTF-16) and long digit runs. */
    boolean[] mask(byte[] b) {
        boolean[] m = new boolean[b.length];
        if (!on) return m;
        for (String k : secrets) {
            byte[] a = Formats.ascii(k);
            byte[] w = new byte[a.length * 2];
            for (int i = 0; i < a.length; i++) w[2 * i] = a[i];
            for (byte[] n : new byte[][] { a, w })
                for (int at = Formats.find(b, 0, b.length, n); at >= 0; at = Formats.find(b, at + 1, b.length, n))
                    for (int i = 0; i < n.length; i++) m[at + i] = true;
        }
        for (int step = 1; step <= 2; step++) {
            for (int i = 0; i < b.length; ) {
                int j = i;
                while (j < b.length && b[j] >= '0' && b[j] <= '9' && (step == 1 || (j + 1 < b.length && b[j + 1] == 0))) j += step;
                if ((j - i) / step >= 14) for (int k = i; k < j; k++) m[k] = true;
                i = j > i ? j : i + 1;
            }
        }
        return m;
    }
}
