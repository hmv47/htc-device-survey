package org.htcsurvey;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** System properties, read by running "getprop" as the caller's own user. */
final class Props {
    private Props() { }

    static Map<String, String> getprop() {
        try {
            Process p = new ProcessBuilder("getprop").redirectErrorStream(true).start();
            p.getOutputStream().close();
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            InputStream is = p.getInputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) > 0) bos.write(buf, 0, n);
            p.waitFor();
            return parse(bos.toString("UTF-8"));
        } catch (Exception e) {
            return new LinkedHashMap<String, String>();
        }
    }

    /** "[key]: [value]" lines. */
    static Map<String, String> parse(String text) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        Matcher x = Pattern.compile("(?m)^\\[([^\\]]+)\\]: \\[(.*)\\]\\s*$").matcher(text);
        while (x.find()) m.put(x.group(1), x.group(2));
        return m;
    }

    /** key=value files, for a tree that is not a running phone. */
    static Map<String, String> files(Source src) {
        Map<String, String> m = new LinkedHashMap<String, String>();
        for (String f : new String[] { "/default.prop", "/system/build.prop" }) {
            String t = src.text(f);
            if (t == null) continue;
            for (String line : t.split("\n")) {
                int eq = line.indexOf('=');
                if (eq > 0 && !line.startsWith("#")) m.put(line.substring(0, eq).trim(), line.substring(eq + 1).trim());
            }
        }
        return m;
    }
}
