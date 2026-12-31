package com.github.costinm.dmesh.chat;

import android.content.Context;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.util.Log;

import com.github.costinm.dmesh.DirectBinder;
import com.github.costinm.dmesh.Fval4Codec;
import com.github.costinm.dmesh.MeshStream;

import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;

public class ChatBridge {
    private static final String TAG = "DMeshChat";
    private static final Object LOCK = new Object();
    private static final ArrayDeque<String> EVENTS = new ArrayDeque<>();
    private static IBinder remote;

    private static ServiceConnection connection;

    private static final DirectBinder CALLBACK = new DirectBinder((code, msg, reply) -> {
        enqueueEvent(decodeEventLine(msg.payload, msg.encoding));
        return true;
    });

    public static void submitText(Context context, String text) {
        Log.d(TAG, "rust ui typed: " + text);
        Context app = context.getApplicationContext();
        sendPayload(app, requestForText(text));
    }

    public static String drainEvents() {
        StringBuilder out = new StringBuilder();
        synchronized (LOCK) {
            while (!EVENTS.isEmpty()) {
                out.append(EVENTS.removeFirst()).append('\n');
            }
        }
        return out.toString();
    }

    private static final ArrayList<MeshStream> PENDING = new ArrayList<>();

    private static MeshStream requestForText(String text) {
        String trimmed = text == null ? "" : text.trim();
        String method;
        String body = trimmed;
        if (trimmed.equals("/messages") || trimmed.startsWith("/messages ")) {
            method = "messages.subscribe";
            String[] parts = trimmed.split("\\s+", 2);
            body = parts.length > 1 ? parts[1].trim() : "all";
        } else if (trimmed.startsWith("/")) {
            String[] parts = trimmed.split("\\s+", 2);
            method = parts[0].substring(1).replace('/', '.');
            body = parts.length > 1 ? parts[1] : "";
        } else {
            method = "chat.message";
        }
        MeshStream stream = new MeshStream(method);
        stream.encoding = MeshStream.ENCODING_FVAL4;
        stream.data.putString("from", "app-chat-ui");
        stream.data.putString("text", body);
        if ("messages.subscribe".equals(method)) {
            stream.data.putString("keys", body);
        }
        stream.fields.put("from", "app-chat-ui");
        stream.fields.put("text", body);
        stream.fields.put("keys", body);

        LinkedHashMap<Object, Object> data = new LinkedHashMap<>();
        data.put("from", "app-chat-ui");
        data.put("text", body);
        if ("messages.subscribe".equals(method)) data.put("keys", body);
        LinkedHashMap<Object, Object> root = new LinkedHashMap<>();
        root.put("method", method);
        root.put("data", data);
        stream.payload = Fval4Codec.encodeValue(root);
        return stream;
    }

    private static String decodeEventLine(byte[] payload, String encoding) {
        if (payload == null || payload.length == 0) return "";
        if (MeshStream.ENCODING_FVAL4.equals(encoding) || "cbor".equals(encoding)) {
            try {
                Object decoded = Fval4Codec.decodeValue(payload);
                return String.valueOf(decoded);
            } catch (IllegalArgumentException ignored) {
                // Fall back to UTF-8 text for diagnostic replies.
            }
        }
        return new String(payload, StandardCharsets.UTF_8);
    }

    private static void sendPayload(Context app, MeshStream req) {
        synchronized (LOCK) {
            if (remote != null) {
                sendNow(req);
                return;
            }
            PENDING.add(req);
        }
        bind(app);
    }

    private static void bind(Context app) {
        synchronized (LOCK) {
            if (connection != null) {
                return;
            }
        }
        Intent intent = new Intent();
        intent.setAction(DirectBinder.ACTION_DIRECT);
        intent.setComponent(new ComponentName(
                "com.github.costinm.dmesh.lm",
                "com.github.costinm.dmesh.lm.DMService"));
        ServiceConnection sc = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName name, IBinder service) {
                ArrayList<MeshStream> copy;
                synchronized (LOCK) {
                    remote = service;
                    copy = new ArrayList<>(PENDING);
                    PENDING.clear();
                }
                for (MeshStream req : copy) {
                    sendNow(req);
                }
            }

            @Override
            public void onServiceDisconnected(ComponentName name) {
                synchronized (LOCK) {
                    remote = null;
                    connection = null;
                }
            }
        };
        synchronized (LOCK) {
            connection = sc;
        }
        if (!app.bindService(intent, sc, Context.BIND_AUTO_CREATE)) {
            synchronized (LOCK) {
                connection = null;
            }
            enqueueEvent("messages.error: bind to app-dmesh failed");
        }
    }

    private static void sendNow(MeshStream req) {
        IBinder binder;
        synchronized (LOCK) {
            binder = remote;
        }
        if (binder == null || req == null) {
            return;
        }
        Bundle extras = req.toDirectExtras();
        if ("messages.subscribe".equals(req.method)) {
            boolean ok = DirectBinder.transactAsync(
                    binder, DirectBinder.TRANSACT_MESSAGE, req.payload,
                    MeshStream.ENCODING_FVAL4, extras, CALLBACK, null);
            if (!ok) {
                enqueueEvent("messages.error: direct binder async send failed");
            }
        } else {
            DirectBinder.DirectMessage[] replyOut = new DirectBinder.DirectMessage[1];
            boolean ok = DirectBinder.transactSync(
                    binder, DirectBinder.TRANSACT_MESSAGE, req.payload,
                    MeshStream.ENCODING_FVAL4, extras, null, replyOut);
            if (ok && replyOut[0] != null && replyOut[0].payload != null && replyOut[0].payload.length > 0) {
                enqueueEvent(decodeEventLine(replyOut[0].payload, replyOut[0].encoding));
            } else if (!ok) {
                boolean asyncOk = DirectBinder.transactAsync(
                        binder, DirectBinder.TRANSACT_MESSAGE, req.payload,
                        MeshStream.ENCODING_FVAL4, extras, CALLBACK, null);
                if (!asyncOk) {
                    enqueueEvent("messages.error: direct binder send failed");
                }
            }
        }
    }

    private static void enqueueEvent(String line) {
        synchronized (LOCK) {
            EVENTS.addLast(line);
            while (EVENTS.size() > 512) {
                EVENTS.removeFirst();
            }
        }
    }
}
