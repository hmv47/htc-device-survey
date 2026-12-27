package org.htcsurvey;

import android.content.Context;
import android.os.Environment;

import java.io.File;
import java.io.FileOutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.Map;

/**
 * Runs the survey for the app and saves the report. The reading is all in
 * Survey and Source; the one file this class writes is the report.
 */
public class SurveyRunner {
    public interface Logger { void log(String line); }

    private final Context ctx;
    private final Logger log;
    boolean redact = true;
    boolean raw;
    boolean useRoot = true;

    public SurveyRunner(Context ctx, Logger log) {
        this.ctx = ctx;
        this.log = log;
    }

    public File run() throws Exception {
        Source.Su su = null;
        if (useRoot) {
            log.log("Looking for root (allow the prompt if one appears)...");
            su = Source.Su.find();
            log.log(su == null ? "No root shell. Parts of the report will say \"unreadable\"."
                    : "Root shell found. It is used for reading only.");
        }
        Survey.Options opt = new Survey.Options();
        opt.mode = "app";
        opt.root = su == null ? "none" : "su";
        opt.redact = redact;
        opt.raw = raw;
        Map<String, String> props = Props.getprop();
        String report = new Survey(new Source.Layered(new Source.Direct(""), su), props, opt, new Survey.Log() {
            public void log(String line) { log.log(line); }
        }).run();
        return write(report, props.get("ro.product.device"));
    }

    private File write(String report, String device) throws Exception {
        String name = "device-survey-" + (device == null ? "phone" : device.replaceAll("[^A-Za-z0-9_-]", "_")) + "-"
                + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(new Date()) + ".txt";
        File[] dirs = { new File(Environment.getExternalStorageDirectory(), "Download"), ctx.getExternalFilesDir(null),
                ctx.getFilesDir() };
        Exception last = null;
        for (File dir : dirs) {
            if (dir == null) continue;
            try {
                if (!dir.exists()) dir.mkdirs();
                File f = new File(dir, name);
                FileOutputStream os = new FileOutputStream(f);
                os.write(report.getBytes("UTF-8"));
                os.close();
                return f;
            } catch (Exception e) {
                last = e;
            }
        }
        throw last == null ? new Exception("no place to save the report") : last;
    }
}
