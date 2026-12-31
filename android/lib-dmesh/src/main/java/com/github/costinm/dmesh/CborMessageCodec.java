package com.github.costinm.dmesh;

import android.os.Bundle;

import java.util.Map;

/**
 * @deprecated Use {@link Fval4Codec} directly. Retained as a thin forwarding shim
 * for callers migrating from the legacy name.
 */
@Deprecated
public final class CborMessageCodec {
    private CborMessageCodec() {
    }

    public static byte[] encodeValue(Object value) {
        return Fval4Codec.encodeValue(value);
    }

    public static Object decodeValue(byte[] bytes) {
        return Fval4Codec.decodeValue(bytes);
    }

    static Map<Object, Object> decodeEnvelopeMap(byte[] bytes) {
        return Fval4Codec.decodeEnvelopeMap(bytes);
    }

    static String decodeUtf8(byte[] bytes) {
        return Fval4Codec.decodeUtf8(bytes);
    }

    public static byte[] encode(MeshStream stream) {
        return Fval4Codec.encode(stream);
    }

    public static byte[] encodeBundle(Bundle bundle) {
        return Fval4Codec.encodeBundle(bundle);
    }

    public static MeshStream decode(byte[] encoded) {
        return Fval4Codec.decode(encoded);
    }
}
