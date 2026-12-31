package com.github.costinm.dmesh;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Tagged FVal4 record envelope shared by requests, responses, and events on Android IPC.
 *
 * <p>Envelope keys follow the canonical mesh/frpc tagged contract:
 * {@code 1} component (numeric tag or name), {@code 2} method (numeric tag or name),
 * {@code 3} correlation id, {@code 5} field map, {@code 6} result, {@code 7} error,
 * {@code 8} timeout in milliseconds, {@code 9} {@code to}, {@code 10} binary payload,
 * {@code 12} {@code from}, {@code 13} numeric component id ({@code cid}), {@code 14} event id.
 * Whole envelopes marshal to FVal4 Part 2 ({@code fval::flat}) {@code byte[]} through
 * {@link Fval4Codec}.
 */
public final class Envelope {
    public Long componentTag;
    public String componentName;
    public Long methodTag;
    public String methodName;
    public Object id;
    public final Map<Object, Object> env = new LinkedHashMap<>();
    public Object result;
    public Object error;
    public Long timeoutMs;
    public Object to;
    public byte[] data;
    public Object from;
    public Long cid;
    public Long event;

    /** Construct a correlated success response envelope. */
    public static Envelope ok(Object id, Object result) {
        Envelope envelope = new Envelope();
        envelope.id = id;
        envelope.result = result;
        return envelope;
    }

    /** Construct a correlated error response envelope. */
    public static Envelope err(Object id, String message) {
        Envelope envelope = new Envelope();
        envelope.id = id;
        Map<Object, Object> errMap = new LinkedHashMap<>();
        errMap.put("error", message == null ? "error" : message);
        envelope.error = errMap;
        return envelope;
    }

    /** Encode the envelope as FVal4 Part 2 flat format ({@code fval::flat}). */
    public byte[] encode() {
        Map<Object, Object> root = new LinkedHashMap<>();
        if ((componentTag != null && componentTag < 0)
                || (methodTag != null && methodTag < 0)
                || (cid != null && cid < 0)
                || (event != null && event < 0)
                || (timeoutMs != null && timeoutMs < 0)) {
            throw new IllegalArgumentException("envelope numeric tags and timeout must be nonnegative");
        }
        if (componentTag != null) root.put(1, componentTag);
        else if (componentName != null) root.put(1, componentName);
        if (methodTag != null) root.put(2, methodTag);
        else if (methodName != null) root.put(2, methodName);
        if (id != null) root.put(3, id);
        if (!env.isEmpty()) root.put(5, env);
        if (result != null) root.put(6, result);
        if (error != null) root.put(7, error);
        if (timeoutMs != null) root.put(8, timeoutMs);
        if (to != null) root.put(9, to);
        if (data != null) root.put(10, data);
        if (from != null) root.put(12, from);
        if (cid != null) root.put(13, cid);
        if (event != null) root.put(14, event);
        return Fval4Codec.encodeValue(root);
    }

    /** Decode one FVal4 tagged record envelope, validating and skipping unknown keys. */
    public static Envelope decode(byte[] bytes) {
        Map<Object, Object> value = Fval4Codec.decodeEnvelopeMap(bytes);
        Envelope envelope = new Envelope();
        for (Map.Entry<?, ?> entry : value.entrySet()) {
            Object key = entry.getKey();
            if (!(key instanceof Long)) {
                throw new IllegalArgumentException("record envelope keys must be integers");
            }
            if ((Long) key < 0 || (Long) key > Integer.MAX_VALUE) continue;
            Object fieldValue = entry.getValue();
            switch (((Long) key).intValue()) {
                case 1:
                    if (fieldValue instanceof Long && (Long) fieldValue >= 0) envelope.componentTag = (Long) fieldValue;
                    else if (fieldValue instanceof String) envelope.componentName = (String) fieldValue;
                    else if (fieldValue instanceof byte[]) envelope.componentName = Fval4Codec.decodeUtf8((byte[]) fieldValue);
                    else throw new IllegalArgumentException("invalid component tag or name");
                    break;
                case 2:
                    if (fieldValue instanceof Long && (Long) fieldValue >= 0) envelope.methodTag = (Long) fieldValue;
                    else if (fieldValue instanceof String) envelope.methodName = (String) fieldValue;
                    else if (fieldValue instanceof byte[]) envelope.methodName = Fval4Codec.decodeUtf8((byte[]) fieldValue);
                    else throw new IllegalArgumentException("invalid method tag or name");
                    break;
                case 3:
                    envelope.id = fieldValue;
                    break;
                case 5:
                    if (!(fieldValue instanceof Map)) {
                        throw new IllegalArgumentException("record fields must be a map");
                    }
                    envelope.env.putAll((Map<?, ?>) fieldValue);
                    break;
                case 6:
                    envelope.result = fieldValue;
                    break;
                case 7:
                    envelope.error = fieldValue;
                    break;
                case 8:
                    if (fieldValue instanceof Long && (Long) fieldValue >= 0) envelope.timeoutMs = (Long) fieldValue;
                    else throw new IllegalArgumentException("invalid envelope timeout");
                    break;
                case 9:
                    envelope.to = fieldValue;
                    break;
                case 10:
                    if (fieldValue instanceof byte[]) envelope.data = (byte[]) fieldValue;
                    else if (fieldValue instanceof String) envelope.data = ((String) fieldValue).getBytes(StandardCharsets.UTF_8);
                    else throw new IllegalArgumentException("invalid envelope data");
                    break;
                case 12:
                    envelope.from = fieldValue;
                    break;
                case 13:
                    if (fieldValue instanceof Long && (Long) fieldValue >= 0) {
                        envelope.cid = (Long) fieldValue;
                        if (envelope.componentTag == null && (Long) fieldValue > 0) {
                            envelope.componentTag = (Long) fieldValue;
                        }
                    } else {
                        throw new IllegalArgumentException("invalid envelope cid");
                    }
                    break;
                case 14:
                    if (fieldValue instanceof Long && (Long) fieldValue >= 0) envelope.event = (Long) fieldValue;
                    else throw new IllegalArgumentException("invalid envelope event");
                    break;
                default:
                    break;
            }
        }
        return envelope;
    }

    /** Put one numeric-tagged request field. */
    public void putField(long tag, Object value) {
        env.put(tag, value);
    }

    /** Put one named request field. */
    public void putField(String name, Object value) {
        env.put(name, value);
    }

    /** Read one numeric-tagged request field. */
    public Object getField(long tag) {
        return env.get(tag);
    }

    /** Read one named request field. */
    public Object getField(String name) {
        return env.get(name);
    }

    public String getStringField(String name, String fallback) {
        Object v = env.get(name);
        if (v == null) return fallback;
        return asString(v);
    }

    public long getLongField(String name, long fallback) {
        Object v = env.get(name);
        if (v instanceof Number) return ((Number) v).longValue();
        return fallback;
    }

    public int getIntField(String name, int fallback) {
        Object v = env.get(name);
        if (v instanceof Number) return ((Number) v).intValue();
        return fallback;
    }

    public boolean getBoolField(String name, boolean fallback) {
        Object v = env.get(name);
        if (v instanceof Boolean) return (Boolean) v;
        return fallback;
    }

    public byte[] getBytesField(String name) {
        Object v = env.get(name);
        return v == null ? null : asBytes(v);
    }

    /** Put one numeric-tagged response field, creating the result map. */
    @SuppressWarnings("unchecked")
    public void putResultField(long tag, Object value) {
        if (!(result instanceof Map)) {
            result = new LinkedHashMap<Object, Object>();
        }
        ((Map<Object, Object>) result).put(tag, value);
    }

    /** Read one numeric-tagged response field. */
    public Object getResultField(long tag) {
        return result instanceof Map ? ((Map<?, ?>) result).get(tag) : null;
    }

    public static List<Object> asList(Object value) {
        return new ArrayList<>((List<?>) value);
    }

    public static List<Integer> asIntList(Object value) {
        List<Integer> out = new ArrayList<>();
        for (Object item : (List<?>) value) out.add(((Number) item).intValue());
        return out;
    }

    public static List<Long> asLongList(Object value) {
        List<Long> out = new ArrayList<>();
        for (Object item : (List<?>) value) out.add(((Number) item).longValue());
        return out;
    }

    public static List<Double> asDoubleList(Object value) {
        List<Double> out = new ArrayList<>();
        for (Object item : (List<?>) value) out.add(((Number) item).doubleValue());
        return out;
    }

    public static String asString(Object value) {
        if (value instanceof String) return (String) value;
        if (value instanceof byte[]) return Fval4Codec.decodeUtf8((byte[]) value);
        return (String) value;
    }

    public static byte[] asBytes(Object value) {
        if (value instanceof byte[]) return (byte[]) value;
        if (value instanceof String) return ((String) value).getBytes(StandardCharsets.UTF_8);
        return (byte[]) value;
    }

    public static List<String> asStringList(Object value) {
        List<String> out = new ArrayList<>();
        for (Object item : (List<?>) value) out.add(asString(item));
        return out;
    }
}
