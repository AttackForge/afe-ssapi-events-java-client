package com.attackforge;

import org.json.JSONException;
import org.json.JSONObject;

/* Stands in for the integration code in notification(). Runs in the client's process, and does what the event asks. */
public class TestHandler {
    private static boolean failed = false;
    private static boolean created = false;

    public static void notification(String method, JSONObject params) throws InterruptedException {
        /* The name of an event, or else its timestamp, shows which one it is */
        String name = params.optString("name", params.optString("timestamp"));
        String action = params.optString("action");

        System.out.format("handling %s %s%n", method, name);

        if (action.startsWith("throw") && !failed) {
            failed = true;

            if (action.equals("throw-json")) {
                throw new JSONException("thrown by the handler");
            }

            throw new IllegalStateException("thrown by the handler");
        }

        if (action.equals("fail") || action.equals("fail-until-created") && !created) {
            throw new IllegalStateException("thrown by the handler");
        }

        if (action.equals("sleep") || action.equals("sleep-and-fail")) {
            Thread.sleep(params.getLong("millis"));
        }

        if (action.equals("sleep-and-fail")) {
            throw new IllegalStateException("thrown by the handler");
        }

        if (action.equals("change")) {
            params.put("timestamp", "changed");
        }

        created |= method.equals("vulnerability-created");
        System.out.format("handled %s %s%n", method, name);
    }
}
