package org.htcsurvey;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;

/** One screen: make the report, then hand it to the share sheet. The app sends nothing itself. */
public class MainActivity extends Activity {

    private static final int REQ_WRITE = 101;

    private TextView pathView;
    private TextView logView;
    private ScrollView scroller;
    private Button genBtn;
    private Button shareBtn;
    private CheckBox rootBox;
    private CheckBox redactBox;
    private CheckBox rawBox;

    private volatile File reportFile;
    private volatile boolean running;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(14);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("Device Survey (read-only)");
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(title.getTypeface(), android.graphics.Typeface.BOLD);
        root.addView(title);

        TextView blurb = new TextView(this);
        blurb.setText("Describes this phone in one text file: model, firmware, kernel, flash "
                + "layout, eMMC, power supplies, and the versions and checksums of its boot "
                + "chain. It only reads; nothing on the phone is changed. Look through the "
                + "file before you send it to anyone.");
        blurb.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        blurb.setPadding(0, dp(6), 0, dp(10));
        root.addView(blurb);

        rootBox = box("Use root if the phone has it (reading only)", true);
        root.addView(rootBox);
        redactBox = box("Leave out serial numbers, IMEI-like numbers and MAC addresses", true);
        root.addView(redactBox);
        rawBox = box("Add the first 512 bytes of partitions the app does not recognise", false);
        root.addView(rawBox);

        genBtn = new Button(this);
        genBtn.setText("Generate report");
        genBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onGenerate(); }
        });
        root.addView(genBtn);

        shareBtn = new Button(this);
        shareBtn.setText("Share report");
        shareBtn.setEnabled(false);
        shareBtn.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { onShare(); }
        });
        root.addView(shareBtn);

        pathView = new TextView(this);
        pathView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        pathView.setPadding(0, dp(8), 0, dp(8));
        root.addView(pathView);

        logView = new TextView(this);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(android.graphics.Typeface.MONOSPACE);
        logView.setTextColor(Color.DKGRAY);

        scroller = new ScrollView(this);
        scroller.addView(logView);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        root.addView(scroller, lp);

        setContentView(root);
    }

    private CheckBox box(String text, boolean on) {
        CheckBox c = new CheckBox(this);
        c.setText(text);
        c.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        c.setChecked(on);
        return c;
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v,
                getResources().getDisplayMetrics());
    }

    private void onGenerate() {
        if (running) return;
        // denied is fine: the report then goes to the app's own folder
        if (Build.VERSION.SDK_INT >= 23) {
            if (checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                    != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(
                        new String[]{android.Manifest.permission.WRITE_EXTERNAL_STORAGE},
                        REQ_WRITE);
                return;
            }
        }
        startSurvey();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions,
                                           int[] grantResults) {
        if (requestCode == REQ_WRITE) {
            startSurvey();
        }
    }

    private void startSurvey() {
        running = true;
        genBtn.setEnabled(false);
        shareBtn.setEnabled(false);
        reportFile = null;
        logView.setText("");
        appendLog("Starting survey...");
        final boolean useRoot = rootBox.isChecked(), redact = redactBox.isChecked(), raw = rawBox.isChecked();

        new Thread(new Runnable() {
            public void run() {
                File result = null;
                String error = null;
                try {
                    SurveyRunner runner = new SurveyRunner(
                            getApplicationContext(),
                            new SurveyRunner.Logger() {
                                public void log(String line) { appendLog(line); }
                            });
                    runner.useRoot = useRoot;
                    runner.redact = redact;
                    runner.raw = raw;
                    result = runner.run();
                } catch (Throwable t) {
                    error = String.valueOf(t);
                }
                final File fResult = result;
                final String fError = error;
                runOnUiThread(new Runnable() {
                    public void run() {
                        running = false;
                        genBtn.setEnabled(true);
                        if (fResult != null) {
                            reportFile = fResult;
                            shareBtn.setEnabled(true);
                            pathView.setText("Saved to:\n" + fResult.getAbsolutePath());
                            appendLog("DONE.");
                        } else {
                            pathView.setText("Failed: " + fError);
                            appendLog("FAILED: " + fError);
                        }
                    }
                });
            }
        }).start();
    }

    private void appendLog(final String line) {
        runOnUiThread(new Runnable() {
            public void run() {
                logView.append(line + "\n");
                scroller.post(new Runnable() {
                    public void run() { scroller.fullScroll(View.FOCUS_DOWN); }
                });
            }
        });
    }

    private void onShare() {
        if (reportFile == null || !reportFile.exists()) {
            Toast.makeText(this, "No report to share yet.", Toast.LENGTH_SHORT).show();
            return;
        }
        // file:// is allowed because targetSdk is 23
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "Device survey: " + Build.MODEL);
        intent.putExtra(Intent.EXTRA_STREAM, Uri.fromFile(reportFile));
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        startActivity(Intent.createChooser(intent, "Share report via"));
    }
}
