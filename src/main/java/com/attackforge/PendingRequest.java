package com.attackforge;

import java.util.List;
import java.util.TimerTask;

/* A subscribe request, which is sent again when the server refuses it */
public class PendingRequest {
    public PendingRequest(List<String> events, String from) {
        this.events = events;
        this.from = from;
    }

    public final List<String> events;
    public final String from;
    public TimerTask timeout = null;
    public int refusals = 0;
    public boolean answered = false;
}
