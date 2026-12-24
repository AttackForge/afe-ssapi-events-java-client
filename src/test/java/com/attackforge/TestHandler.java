package com.attackforge;

import org.json.JSONException;
import org.json.JSONObject;

/* Stands in for the integration code in notification(). Runs in the client's process, and does what the event asks. */
public class TestHandler {
    private static boolean failed = false;

    public static void notification(String method, JSONObject params) throws InterruptedException {
        String timestamp = params.getString("timestamp");
        String action = params.optString("action");

        System.out.format("handling %s %s%n", method, timestamp);

        if (action.startsWith("throw") && !failed) {
            failed = true;

            if (action.equals("throw-json")) {
                throw new JSONException("thrown by the handler");
            }

            throw new IllegalStateException("thrown by the handler");
        }

        if (action.equals("sleep")) {
            Thread.sleep(params.getLong("millis"));
        }

        System.out.format("handled %s %s%n", method, timestamp);
    }
}
