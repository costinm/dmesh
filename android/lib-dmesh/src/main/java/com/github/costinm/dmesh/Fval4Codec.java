package com.github.costinm.dmesh;

import android.os.Bundle;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bounded Part 2 ({@code fval::flat}) codec for Android IPC, Bundle marshalling,
 * and generic tagged envelopes.
 *
 * <p>Produces and consumes 4-byte aligned little-endian {@code u32} word buffers
 * with backward relative offsets and a single root footer word, bit-for-bit
 * compatible with Rust {@code fval::flat::Builder} and {@code fval::flat::Flat}.
 */
public final class Fval4Codec {
    private static final int MAX_BYTES = 1024 * 1024;
    private static final int MAX_WORDS = MAX_BYTES / 4;
    private static final int MAX_ITEMS = 4096;
    private static final int MAX_DEPTH = 32;
    private static final int MAX_CONTAINER = 4096;

    private static final int MAX_TAG = (1 << 29) - 1;
    private static final int MAX_REL_WORDS = 0x3FFF;
    private static final int MAX_SLICE_LEN = 0xFFFC;
    private static final int MAX_DIR_COUNT = 0x0FFF;

    private static final int CKIND_LIST = 0;
    private static final int CKIND_SET = 1;
    private static final int CKIND_MAP = 2;
    private static final int CKIND_TAGGED = 3;

    private static final int EXT_INLINE_B0 = 0x0;
    private static final int EXT_INLINE_B1 = 0x1;
    private static final int EXT_INLINE_B2 = 0x2;
    private static final int EXT_INLINE_B3 = 0x3;
    private static final int EXT_REF = 0x4;
    private static final int EXT_VEC = 0x5;
    private static final int EXT_WIDE = 0x6;
    private static final int EXT_NEG_SLICE = 0x8;
    private static final int EXT_UINT_SLICE = 0x9;
    private static final int EXT_FLOAT_SLICE = 0xA;
    private static final int EXT_NONE = 0xB;
    private static final int EXT_FALSE = 0xC;
    private static final int EXT_TRUE = 0xD;

    private static final int WIDE_SLICE = 0;
    private static final int WIDE_LIST = 1;
    private static final int WIDE_SET = 2;
    private static final int WIDE_MAP = 3;
    private static final int WIDE_TAGGED = 4;
    private static final int WIDE_UINT_SLICE = 5;
    private static final int WIDE_NEG_SLICE = 6;
    private static final int WIDE_FLOAT_SLICE = 7;
    private static final int WIDE_VEC = 8;

    private static final int SLOT_NONE = 0xDB00_0000;
    private static final int SLOT_FALSE = 0xDC00_0000;
    private static final int SLOT_TRUE = 0xDD00_0000;
    private static final int SLOT_EMPTY_BYTES = 0xD000_0000;

    private static final int ROOT_FLAG_SORTED = 1 << 23;
    private static final int ROOT_SLOT_AT_PREV = 0xDF00_0000;
    private static final int ROOT_CONTAINER_RESERVED_MASK = 0x0370_0000;
    private static final int ROOT_PREV_RESERVED_MASK = 0x007F_FFFF;
    private static final int MAX_ROOT_DIR_COUNT = 0x000F_FFFF;

    private static final int KIND_UINT = 0;
    private static final int KIND_NEG = 1;
    private static final int KIND_F32 = 2;
    private static final int KIND_F64 = 3;
    private static final int KIND_BYTES = 4;
    private static final int KIND_NONE = 5;
    private static final int KIND_BOOL = 6;
    private static final int KIND_LIST = 7;
    private static final int KIND_SET = 8;
    private static final int KIND_MAP = 9;
    private static final int KIND_TAGGED = 10;
    private static final int KIND_VEC = 11;
    private static final int KIND_EXT_REF = 12;

    private Fval4Codec() {
    }

    /** Encode one generic value in Part 2 flat format (no Bundle required). */
    public static byte[] encodeValue(Object value) {
        FlatBuilder builder = new FlatBuilder();
        builder.writeValue(value, 0);
        return builder.finish();
    }

    /** Decode one generic Part 2 flat value. */
    public static Object decodeValue(byte[] bytes) {
        FlatReader reader = new FlatReader(bytes);
        return reader.readGenericRoot();
    }

    // Envelope keys are integer tags. Decode known fields normally and validate/skip
    // unknown values without materializing extended-only constructs like VEC/SET.
    static Map<Object, Object> decodeEnvelopeMap(byte[] bytes) {
        FlatReader reader = new FlatReader(bytes);
        return reader.readEnvelopeMap();
    }

    static String decodeUtf8(byte[] bytes) {
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("invalid UTF-8", e);
        }
    }

    public static byte[] encode(MeshStream stream) {
        return encodeBundle(stream.toDirectExtras());
    }

    /** Encode a bounded typed Bundle for a schema-owned platform adapter. */
    public static byte[] encodeBundle(Bundle bundle) {
        FlatBuilder builder = new FlatBuilder();
        builder.writeBundle(bundle, 0);
        return builder.finish();
    }

    public static MeshStream decode(byte[] encoded) {
        FlatReader reader = new FlatReader(encoded);
        Bundle envelope = reader.readBundleRoot();
        return MeshStream.fromDirect(encoded, MeshStream.ENCODING_FVAL4, envelope);
    }

    private static boolean canEncodeAsTagged(Map<?, ?> map) {
        long prev = 0L;
        for (Object key : map.keySet()) {
            if (!(key instanceof Integer || key instanceof Long)) return false;
            long tag = ((Number) key).longValue();
            if (tag <= 0L || tag > MAX_TAG || tag <= prev) return false;
            prev = tag;
        }
        return true;
    }

    private static boolean isValidMapKey(Object key) {
        return key instanceof String
                || key instanceof byte[]
                || key instanceof Integer
                || key instanceof Long
                || key instanceof Boolean;
    }

    private static void checkContainer(long count) {
        if (count < 0 || count > MAX_CONTAINER) {
            throw new IllegalArgumentException("flat container exceeds limit");
        }
    }

    private static byte[] encodeUtf8(String value, int maxRemaining) {
        if (value.length() > maxRemaining) {
            throw new IllegalArgumentException("flat output exceeds limit");
        }
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            if (encoded.remaining() > maxRemaining) {
                throw new IllegalArgumentException("flat output exceeds limit");
            }
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("invalid UTF-16 text", e);
        }
    }

    private static boolean hasBinaryControlBytes(byte[] bytes) {
        for (byte b : bytes) {
            int u = b & 0xff;
            if ((u < 0x20 && u != '\t' && u != '\n' && u != '\r') || u == 0x7f) {
                return true;
            }
        }
        return false;
    }

    private static Object decodeStringOrBytes(byte[] bytes) {
        if (hasBinaryControlBytes(bytes)) return bytes;
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return bytes;
        }
    }

    // =========================================================================
    // 1-Pass Bottom-Up Part 2 Builder (matches fval::flat::Builder bit-for-bit)
    // =========================================================================

    private static final int STAGED_INLINE = 0;
    private static final int STAGED_SLICE = 1;
    private static final int STAGED_UINT_SLICE = 2;
    private static final int STAGED_NEG_SLICE = 3;
    private static final int STAGED_FLOAT_SLICE = 4;
    private static final int STAGED_DIR = 5;
    private static final int STAGED_WIDE = 6;

    private static final class StagedSlot {
        final int kind;
        final int a; // Inline: word; Slice/Uint/Neg/Float: targetWord; Dir: dirWord; Wide: descWord
        final int b; // Slice/Uint/Neg/Float: byteLen; Dir: count
        final int c; // Dir: ckind

        StagedSlot(int kind, int a, int b, int c) {
            this.kind = kind;
            this.a = a;
            this.b = b;
            this.c = c;
        }

        static StagedSlot inline(int word) {
            return new StagedSlot(STAGED_INLINE, word, 0, 0);
        }

        static StagedSlot slice(int targetWord, int len) {
            return new StagedSlot(STAGED_SLICE, targetWord, len, 0);
        }

        static StagedSlot uintSlice(int targetWord, int len) {
            return new StagedSlot(STAGED_UINT_SLICE, targetWord, len, 0);
        }

        static StagedSlot negSlice(int targetWord, int len) {
            return new StagedSlot(STAGED_NEG_SLICE, targetWord, len, 0);
        }

        static StagedSlot floatSlice(int targetWord, int len) {
            return new StagedSlot(STAGED_FLOAT_SLICE, targetWord, len, 0);
        }

        static StagedSlot dir(int ckind, int dirWord, int count) {
            return new StagedSlot(STAGED_DIR, dirWord, count, ckind);
        }

        static StagedSlot wide(int descWord) {
            return new StagedSlot(STAGED_WIDE, descWord, 0, 0);
        }
    }

    private static final class FlatBuilder {
        private int[] words = new int[32];
        private int wordLen = 0;
        private int items = 0;
        private StagedSlot root;

        private void ensureWords(int extra) {
            if (extra < 0 || extra > MAX_WORDS - wordLen) {
                throw new IllegalArgumentException("flat output exceeds limit");
            }
            int needed = wordLen + extra;
            if (needed > words.length) {
                int cap = Math.max(words.length * 2, needed);
                if (cap > MAX_WORDS) cap = MAX_WORDS;
                words = Arrays.copyOf(words, cap);
            }
        }

        private int pushWord(int w) {
            ensureWords(1);
            int idx = wordLen++;
            words[idx] = w;
            return idx;
        }

        private int pushPaddedBytes(byte[] bytes) {
            if (bytes.length > 0 && (bytes.length & 7) == 0 && (wordLen & 1) != 0) {
                pushWord(0);
            }
            int startWord = wordLen;
            int nWords = (bytes.length + 3) >>> 2;
            ensureWords(nWords);
            int i = 0;
            while (i + 4 <= bytes.length) {
                int w = (bytes[i] & 0xff)
                        | ((bytes[i + 1] & 0xff) << 8)
                        | ((bytes[i + 2] & 0xff) << 16)
                        | ((bytes[i + 3] & 0xff) << 24);
                words[wordLen++] = w;
                i += 4;
            }
            if (i < bytes.length) {
                int w = 0;
                int shift = 0;
                while (i < bytes.length) {
                    w |= (bytes[i++] & 0xff) << shift;
                    shift += 8;
                }
                words[wordLen++] = w;
            }
            return startWord;
        }

        private int pushLeInt(int v) {
            return pushWord(v);
        }

        private int pushLeLong(long v) {
            if ((wordLen & 1) != 0) {
                pushWord(0);
            }
            int startWord = wordLen;
            ensureWords(2);
            words[wordLen++] = (int) v;
            words[wordLen++] = (int) (v >>> 32);
            return startWord;
        }

        private byte[] getSliceBytes(int startWord, int byteLen) {
            byte[] out = new byte[byteLen];
            for (int i = 0; i < byteLen; i++) {
                int w = words[startWord + (i >>> 2)];
                out[i] = (byte) ((w >>> ((i & 3) * 8)) & 0xff);
            }
            return out;
        }

        private int getSliceWord(int startWord) {
            return words[startWord];
        }

        private long getSliceLong(int startWord) {
            return (words[startWord] & 0xffff_ffffL) | ((long) words[startWord + 1] << 32);
        }

        private void checkItem(int depth) {
            if (depth > MAX_DEPTH || ++items > MAX_ITEMS) {
                throw new IllegalArgumentException("flat nesting or item limit");
            }
        }

        void writeBundle(Bundle bundle, int depth) {
            root = buildBundle(bundle, depth);
        }

        void writeValue(Object value, int depth) {
            root = buildValue(value, depth);
        }

        private StagedSlot buildBundle(Bundle bundle, int depth) {
            checkItem(depth);
            Bundle value = bundle == null ? Bundle.EMPTY : bundle;
            ArrayList<String> keys = new ArrayList<>(value.keySet());
            Collections.sort(keys);
            checkContainer(keys.size());
            if (keys.isEmpty()) {
                return StagedSlot.dir(CKIND_MAP, 0, 0);
            }
            StagedSlot[] staged = new StagedSlot[keys.size() * 2];
            int pos = 0;
            for (String key : keys) {
                staged[pos++] = buildValue(key, depth + 1);
                staged[pos++] = buildValue(value.get(key), depth + 1);
            }
            return finalizeContainer(CKIND_MAP, staged, keys.size());
        }

        private StagedSlot buildValue(Object value, int depth) {
            checkItem(depth);
            if (value == null) {
                return StagedSlot.inline(SLOT_NONE);
            }
            if (value instanceof String) {
                byte[] bytes = encodeUtf8((String) value, MAX_BYTES - wordLen * 4);
                return stageBytes(bytes);
            }
            if (value instanceof Boolean) {
                return StagedSlot.inline((Boolean) value ? SLOT_TRUE : SLOT_FALSE);
            }
            if (value instanceof Float) {
                float f = (Float) value;
                int bits = Float.isNaN(f) ? 0x7fc0_0000 : Float.floatToRawIntBits(f);
                int target = pushLeInt(bits);
                return StagedSlot.floatSlice(target, 4);
            }
            if (value instanceof Double) {
                double d = (Double) value;
                long bits = Double.isNaN(d) ? 0x7ff8_0000_0000_0000L : Double.doubleToRawLongBits(d);
                int target = pushLeLong(bits);
                return StagedSlot.floatSlice(target, 8);
            }
            if (value instanceof Integer || value instanceof Long) {
                long n = ((Number) value).longValue();
                if (n >= 0L) {
                    if (n <= 0x7FFF_FFFFL) {
                        return StagedSlot.inline((int) n);
                    }
                    if (n <= 0xFFFF_FFFFL) {
                        int target = pushLeInt((int) n);
                        return StagedSlot.uintSlice(target, 4);
                    }
                    int target = pushLeLong(n);
                    return StagedSlot.uintSlice(target, 8);
                } else {
                    if (n >= -(1L << 29)) {
                        return StagedSlot.inline((int) n);
                    }
                    if (n >= Integer.MIN_VALUE) {
                        int target = pushLeInt((int) n);
                        return StagedSlot.negSlice(target, 4);
                    }
                    int target = pushLeLong(n);
                    return StagedSlot.negSlice(target, 8);
                }
            }
            if (value instanceof byte[]) {
                byte[] bytes = (byte[]) value;
                if (bytes.length > MAX_BYTES - wordLen * 4) {
                    throw new IllegalArgumentException("flat output exceeds limit");
                }
                return stageBytes(bytes);
            }
            if (value instanceof Bundle) {
                // buildBundle checks item count itself, so undo double-count.
                items--;
                return buildBundle((Bundle) value, depth);
            }
            if (value instanceof int[]) {
                int[] values = (int[]) value;
                checkContainer(values.length);
                if (values.length == 0) return StagedSlot.dir(CKIND_LIST, 0, 0);
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) staged[i] = buildValue(values[i], depth + 1);
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof long[]) {
                long[] values = (long[]) value;
                checkContainer(values.length);
                if (values.length == 0) return StagedSlot.dir(CKIND_LIST, 0, 0);
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) staged[i] = buildValue(values[i], depth + 1);
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof boolean[]) {
                boolean[] values = (boolean[]) value;
                checkContainer(values.length);
                if (values.length == 0) return StagedSlot.dir(CKIND_LIST, 0, 0);
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) staged[i] = buildValue(values[i], depth + 1);
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof float[]) {
                float[] values = (float[]) value;
                checkContainer(values.length);
                if (values.length == 0) return StagedSlot.dir(CKIND_LIST, 0, 0);
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) staged[i] = buildValue(values[i], depth + 1);
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof double[]) {
                double[] values = (double[]) value;
                checkContainer(values.length);
                if (values.length == 0) return StagedSlot.dir(CKIND_LIST, 0, 0);
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) staged[i] = buildValue(values[i], depth + 1);
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof String[]) {
                String[] values = (String[]) value;
                checkContainer(values.length);
                if (values.length == 0) {
                    return StagedSlot.dir(CKIND_LIST, 0, 0);
                }
                StagedSlot[] staged = new StagedSlot[values.length];
                for (int i = 0; i < values.length; i++) {
                    staged[i] = buildValue(values[i], depth + 1);
                }
                return finalizeContainer(CKIND_LIST, staged, values.length);
            }
            if (value instanceof List) {
                List<?> values = (List<?>) value;
                checkContainer(values.size());
                if (values.isEmpty()) {
                    return StagedSlot.dir(CKIND_LIST, 0, 0);
                }
                StagedSlot[] staged = new StagedSlot[values.size()];
                for (int i = 0; i < values.size(); i++) {
                    staged[i] = buildValue(values.get(i), depth + 1);
                }
                return finalizeContainer(CKIND_LIST, staged, values.size());
            }
            if (value instanceof Map) {
                Map<?, ?> map = (Map<?, ?>) value;
                checkContainer(map.size());
                int ckind = canEncodeAsTagged(map) ? CKIND_TAGGED : CKIND_MAP;
                if (map.isEmpty()) {
                    return StagedSlot.dir(ckind, 0, 0);
                }
                StagedSlot[] staged = new StagedSlot[map.size() * 2];
                int pos = 0;
                for (Map.Entry<?, ?> entry : map.entrySet()) {
                    Object key = entry.getKey();
                    if (!isValidMapKey(key)) {
                        throw new IllegalArgumentException("unsupported flat map key type");
                    }
                    staged[pos++] = buildValue(key, depth + 1);
                    staged[pos++] = buildValue(entry.getValue(), depth + 1);
                }
                return finalizeContainer(ckind, staged, map.size());
            }
            throw new IllegalArgumentException("unsupported flat Bundle value " + value.getClass().getName());
        }

        private StagedSlot stageBytes(byte[] bytes) {
            if (bytes.length <= 3) {
                int w = 0xD000_0000 | (bytes.length << 24);
                for (int i = 0; i < bytes.length; i++) {
                    w |= (bytes[i] & 0xff) << (i * 8);
                }
                return StagedSlot.inline(w);
            }
            int target = pushPaddedBytes(bytes);
            return StagedSlot.slice(target, bytes.length);
        }

        private StagedSlot finalizeContainer(int ckind, StagedSlot[] staged, int count) {
            if (ckind == CKIND_MAP) {
                sortMapEntries(staged, count);
                for (int i = 1; i < count; i++) {
                    if (compareStagedKeys(staged[(i - 1) * 2], staged[i * 2]) == 0) {
                        throw new IllegalArgumentException("duplicate flat map key");
                    }
                }
            }
            // Fixed-point WIDE promotion pre-pass before writing the contiguous directory.
            while (true) {
                int promoted = 0;
                int dirEst = wordLen;
                for (int i = 0; i < staged.length; i++) {
                    StagedSlot entry = staged[i];
                    if (entry.kind != STAGED_WIDE && needsWide(entry, dirEst + promoted * 3)) {
                        int descWord = emitWideDesc(entry);
                        staged[i] = StagedSlot.wide(descWord);
                        promoted++;
                    }
                }
                if (promoted == 0) break;
            }

            int dirWord = wordLen;
            for (StagedSlot entry : staged) {
                pushWord(encodeStagedSlot(entry, dirWord));
            }
            return StagedSlot.dir(ckind, dirWord, count);
        }

        private void sortMapEntries(StagedSlot[] staged, int count) {
            if (count <= 1) return;
            Integer[] order = new Integer[count];
            for (int i = 0; i < count; i++) order[i] = i;
            Arrays.sort(order, (a, b) -> compareStagedKeys(staged[a * 2], staged[b * 2]));
            StagedSlot[] copy = Arrays.copyOf(staged, count * 2);
            for (int i = 0; i < count; i++) {
                staged[i * 2] = copy[order[i] * 2];
                staged[i * 2 + 1] = copy[order[i] * 2 + 1];
            }
        }

        private int stagedKeyRank(StagedSlot s) {
            if (s.kind == STAGED_NEG_SLICE) return 0;
            if (s.kind == STAGED_INLINE) {
                int w = s.a;
                if ((w >>> 29) == 7) return 0;
                if ((w >>> 31) == 0) return 1;
                if (w == SLOT_FALSE || w == SLOT_TRUE) return 3;
                return 2;
            }
            if (s.kind == STAGED_UINT_SLICE) return 1;
            return 2;
        }

        private int compareStagedKeys(StagedSlot a, StagedSlot b) {
            int ra = stagedKeyRank(a);
            int rb = stagedKeyRank(b);
            if (ra != rb) return Integer.compare(ra, rb);
            switch (ra) {
                case 0:
                    return Long.compare(stagedAsNeg(a), stagedAsNeg(b));
                case 1:
                    return Long.compareUnsigned(stagedAsUint(a), stagedAsUint(b));
                case 3:
                    return Boolean.compare(a.a == SLOT_TRUE, b.a == SLOT_TRUE);
                default:
                    return compareUnsignedBytes(stagedAsBytes(a), stagedAsBytes(b));
            }
        }

        private long stagedAsNeg(StagedSlot s) {
            if (s.kind == STAGED_INLINE) return s.a;
            return s.b == 4 ? getSliceWord(s.a) : getSliceLong(s.a);
        }

        private long stagedAsUint(StagedSlot s) {
            if (s.kind == STAGED_INLINE) return s.a & 0xffff_ffffL;
            return s.b == 4 ? (getSliceWord(s.a) & 0xffff_ffffL) : getSliceLong(s.a);
        }

        private byte[] stagedAsBytes(StagedSlot s) {
            if (s.kind == STAGED_INLINE) {
                int len = (s.a >>> 24) & 3;
                byte[] out = new byte[len];
                for (int i = 0; i < len; i++) out[i] = (byte) ((s.a >>> (i * 8)) & 0xff);
                return out;
            }
            return getSliceBytes(s.a, s.b);
        }

        private boolean needsWide(StagedSlot entry, int estSlotWord) {
            switch (entry.kind) {
                case STAGED_INLINE:
                    return false;
                case STAGED_SLICE:
                    return entry.b > MAX_SLICE_LEN || (estSlotWord - entry.a) > MAX_REL_WORDS;
                case STAGED_UINT_SLICE:
                case STAGED_NEG_SLICE:
                case STAGED_FLOAT_SLICE:
                case STAGED_WIDE:
                    return (estSlotWord - entry.a) > MAX_REL_WORDS;
                case STAGED_DIR:
                    return entry.b > MAX_DIR_COUNT || (entry.b > 0 && (estSlotWord - entry.a) > MAX_REL_WORDS);
                default:
                    return false;
            }
        }

        private int emitWideDesc(StagedSlot entry) {
            int descWord = wordLen;
            int wk;
            int targetWord = entry.a;
            int lenOrCnt = entry.b;
            switch (entry.kind) {
                case STAGED_SLICE:
                    wk = WIDE_SLICE;
                    break;
                case STAGED_UINT_SLICE:
                    wk = WIDE_UINT_SLICE;
                    break;
                case STAGED_NEG_SLICE:
                    wk = WIDE_NEG_SLICE;
                    break;
                case STAGED_FLOAT_SLICE:
                    wk = WIDE_FLOAT_SLICE;
                    break;
                case STAGED_DIR:
                    wk = entry.c + 1;
                    break;
                default:
                    throw new IllegalArgumentException("cannot promote slot to WIDE");
            }
            int rel;
            if (lenOrCnt == 0 && (wk == WIDE_LIST || wk == WIDE_SET || wk == WIDE_MAP || wk == WIDE_TAGGED)) {
                rel = 0;
            } else {
                rel = descWord - targetWord;
                if (rel <= 0) throw new IllegalArgumentException("invalid WIDE relative offset");
            }
            pushWord(wk);
            pushWord(rel);
            pushWord(lenOrCnt);
            return descWord;
        }

        private int encodeStagedSlot(StagedSlot entry, int slotWord) {
            switch (entry.kind) {
                case STAGED_INLINE:
                    return entry.a;
                case STAGED_SLICE: {
                    int rel = slotWord - entry.a;
                    if (rel <= 0 || rel > MAX_REL_WORDS || entry.b < 4 || entry.b > MAX_SLICE_LEN) {
                        throw new IllegalArgumentException("flat SLICE bounds exceeded");
                    }
                    return 0x8000_0000 | (rel << 16) | entry.b;
                }
                case STAGED_UINT_SLICE: {
                    int rel = slotWord - entry.a;
                    if (rel <= 0 || rel > MAX_REL_WORDS) {
                        throw new IllegalArgumentException("flat UINT_SLICE bounds exceeded");
                    }
                    return 0xD000_0000 | (EXT_UINT_SLICE << 24) | (entry.b << 14) | rel;
                }
                case STAGED_NEG_SLICE: {
                    int rel = slotWord - entry.a;
                    if (rel <= 0 || rel > MAX_REL_WORDS) {
                        throw new IllegalArgumentException("flat NEG_SLICE bounds exceeded");
                    }
                    return 0xD000_0000 | (EXT_NEG_SLICE << 24) | (entry.b << 14) | rel;
                }
                case STAGED_FLOAT_SLICE: {
                    int rel = slotWord - entry.a;
                    if (rel <= 0 || rel > MAX_REL_WORDS) {
                        throw new IllegalArgumentException("flat FLOAT_SLICE bounds exceeded");
                    }
                    return 0xD000_0000 | (EXT_FLOAT_SLICE << 24) | (entry.b << 14) | rel;
                }
                case STAGED_DIR: {
                    if (entry.b > MAX_DIR_COUNT) {
                        throw new IllegalArgumentException("flat DIR count exceeded");
                    }
                    int rel = 0;
                    if (entry.b > 0) {
                        rel = slotWord - entry.a;
                        if (rel <= 0 || rel > MAX_REL_WORDS) {
                            throw new IllegalArgumentException("flat DIR bounds exceeded");
                        }
                    }
                    return 0xC000_0000 | (entry.c << 26) | (rel << 12) | entry.b;
                }
                case STAGED_WIDE: {
                    int rel = slotWord - entry.a;
                    if (rel <= 0 || rel > MAX_REL_WORDS) {
                        throw new IllegalArgumentException("flat WIDE bounds exceeded");
                    }
                    return 0xD000_0000 | (EXT_WIDE << 24) | rel;
                }
                default:
                    throw new IllegalArgumentException("invalid staged slot");
            }
        }

        byte[] finish() {
            if (root == null) throw new IllegalArgumentException("empty flat buffer");
            StagedSlot r = root;
            int flags = ROOT_FLAG_SORTED;
            if (r.kind == STAGED_DIR) {
                int stride = (r.c == CKIND_MAP || r.c == CKIND_TAGGED) ? 2 : 1;
                if (r.b <= MAX_ROOT_DIR_COUNT && (r.b == 0 || r.a + r.b * stride == wordLen)) {
                    pushWord(0xC000_0000 | (r.c << 26) | flags | r.b);
                    return toBytes();
                }
            }
            if (needsWide(r, wordLen)) {
                int descWord = emitWideDesc(r);
                r = StagedSlot.wide(descWord);
            }
            int rootSlotWord = wordLen;
            pushWord(encodeStagedSlot(r, rootSlotWord));
            pushWord(ROOT_SLOT_AT_PREV | flags);
            return toBytes();
        }

        private byte[] toBytes() {
            byte[] out = new byte[wordLen * 4];
            for (int i = 0; i < wordLen; i++) {
                int w = words[i];
                int off = i * 4;
                out[off] = (byte) (w & 0xff);
                out[off + 1] = (byte) ((w >>> 8) & 0xff);
                out[off + 2] = (byte) ((w >>> 16) & 0xff);
                out[off + 3] = (byte) ((w >>> 24) & 0xff);
            }
            return out;
        }
    }

    private static int compareUnsignedBytes(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int cmp = Integer.compare(a[i] & 0xff, b[i] & 0xff);
            if (cmp != 0) return cmp;
        }
        return Integer.compare(a.length, b.length);
    }

    // =========================================================================
    // Zero-Recursion Validating Part 2 Reader (matches fval::flat::Flat)
    // =========================================================================

    private static final class FlatReader {
        private final byte[] buf;
        private final int nWords;
        private final int rootWordIdx;
        private final boolean sorted;
        private int items;

        FlatReader(byte[] input) {
            this.buf = input == null ? new byte[0] : input;
            if (this.buf.length > MAX_BYTES) {
                throw new IllegalArgumentException("flat input exceeds limit");
            }
            if (this.buf.length < 4 || (this.buf.length & 3) != 0) {
                throw new IllegalArgumentException("flat buffer must be non-empty and 4-byte aligned");
            }
            this.nWords = this.buf.length >>> 2;
            int footer = word(this.nWords - 1);
            if ((footer >>> 28) == 0xC) {
                if ((footer & ROOT_CONTAINER_RESERVED_MASK) != 0) {
                    throw new IllegalArgumentException("invalid flat container root footer");
                }
                this.rootWordIdx = this.nWords - 1;
            } else if ((footer >>> 24) == (ROOT_SLOT_AT_PREV >>> 24)) {
                if (this.nWords < 2 || (footer & ROOT_PREV_RESERVED_MASK) != 0) {
                    throw new IllegalArgumentException("invalid flat root footer");
                }
                this.rootWordIdx = this.nWords - 2;
            } else {
                throw new IllegalArgumentException("invalid flat root footer");
            }
            this.sorted = (footer & ROOT_FLAG_SORTED) != 0;
        }

        private int word(int wordIdx) {
            if (wordIdx < 0 || wordIdx >= nWords) {
                throw new IllegalArgumentException("flat word index out of bounds");
            }
            int off = wordIdx * 4;
            return (buf[off] & 0xff)
                    | ((buf[off + 1] & 0xff) << 8)
                    | ((buf[off + 2] & 0xff) << 16)
                    | ((buf[off + 3] & 0xff) << 24);
        }

        private int readLeIntAt(int byteOff) {
            return (buf[byteOff] & 0xff)
                    | ((buf[byteOff + 1] & 0xff) << 8)
                    | ((buf[byteOff + 2] & 0xff) << 16)
                    | ((buf[byteOff + 3] & 0xff) << 24);
        }

        private long readLeLongAt(int byteOff) {
            return (readLeIntAt(byteOff) & 0xffff_ffffL)
                    | ((long) readLeIntAt(byteOff + 4) << 32);
        }

        private void checkItem(int depth) {
            if (depth > MAX_DEPTH || ++items > MAX_ITEMS) {
                throw new IllegalArgumentException("flat nesting or item limit");
            }
        }

        private int backwardSliceOffset(int baseWord, int relWords, int byteLen) {
            if (relWords <= 0 || relWords > baseWord || byteLen < 0) {
                throw new IllegalArgumentException("flat backward slice out of bounds");
            }
            int targetWord = baseWord - relWords;
            long start = (long) targetWord * 4L;
            long limit = (long) baseWord * 4L;
            long end = start + (long) byteLen;
            if (end > limit || end > buf.length) {
                throw new IllegalArgumentException("flat slice overflows base slot");
            }
            return (int) start;
        }

        private int[] readWideDesc(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            if ((s >>> 24) != (0xD0 | EXT_WIDE)) {
                throw new IllegalArgumentException("expected WIDE slot");
            }
            int rel = s & 0x3FFF;
            if (rel <= 0 || rel > baseWord) {
                throw new IllegalArgumentException("WIDE descriptor out of bounds");
            }
            int descWord = baseWord - rel;
            if (descWord + 3 > baseWord) {
                throw new IllegalArgumentException("WIDE descriptor overlaps directory");
            }
            int wk = word(descWord);
            int targetRel = word(descWord + 1);
            int lenOrCnt = word(descWord + 2);
            if (targetRel < 0 || lenOrCnt < 0) {
                throw new IllegalArgumentException("WIDE descriptor exceeds bounds");
            }
            int targetWord;
            if (lenOrCnt == 0 && (wk == WIDE_LIST || wk == WIDE_SET || wk == WIDE_MAP || wk == WIDE_TAGGED)) {
                if (targetRel != 0) {
                    throw new IllegalArgumentException("empty WIDE container must have rel=0");
                }
                targetWord = 0;
            } else {
                if (targetRel <= 0 || targetRel > descWord) {
                    throw new IllegalArgumentException("WIDE target out of bounds");
                }
                targetWord = descWord - targetRel;
            }
            return new int[] {wk, targetWord, lenOrCnt, descWord};
        }

        private int[] dirBounds(int baseWord, int wordIdx, int expectedCkind) {
            int s = word(wordIdx);
            if (wordIdx == nWords - 1) {
                if ((s >>> 28) != 0xC || (s & ROOT_CONTAINER_RESERVED_MASK) != 0) {
                    throw new IllegalArgumentException("invalid flat container root footer");
                }
                int ck = (s >>> 26) & 3;
                if (ck != expectedCkind) {
                    throw new IllegalArgumentException("flat container kind mismatch");
                }
                int count = s & MAX_ROOT_DIR_COUNT;
                if (count == 0) {
                    return new int[] {0, 0};
                }
                long dirWords = (ck == CKIND_MAP || ck == CKIND_TAGGED) ? (long) count * 2L : (long) count;
                if (dirWords > wordIdx) {
                    throw new IllegalArgumentException("flat root directory out of bounds");
                }
                return new int[] {(int) (wordIdx - dirWords), count};
            }
            if ((s >>> 28) == 0xC) {
                int ck = (s >>> 26) & 3;
                if (ck != expectedCkind) {
                    throw new IllegalArgumentException("flat container kind mismatch");
                }
                int rel = (s >>> 12) & 0x3FFF;
                int count = s & 0x0FFF;
                if (count == 0) {
                    if (rel != 0) throw new IllegalArgumentException("empty container must have rel=0");
                    return new int[] {0, 0};
                }
                if (rel <= 0 || rel > baseWord) {
                    throw new IllegalArgumentException("flat directory out of bounds");
                }
                int dirWord = baseWord - rel;
                long dirWords = (ck == CKIND_MAP || ck == CKIND_TAGGED) ? (long) count * 2L : (long) count;
                if ((long) dirWord + dirWords > baseWord) {
                    throw new IllegalArgumentException("flat directory overlaps parent directory");
                }
                return new int[] {dirWord, count};
            }
            if ((s >>> 24) == (0xD0 | EXT_WIDE)) {
                int[] wd = readWideDesc(baseWord, wordIdx);
                int wk = wd[0];
                int dirWord = wd[1];
                int count = wd[2];
                int descWord = wd[3];
                if (wk != expectedCkind + 1) {
                    throw new IllegalArgumentException("WIDE container kind mismatch");
                }
                long dirWords = (expectedCkind == CKIND_MAP || expectedCkind == CKIND_TAGGED)
                        ? (long) count * 2L : (long) count;
                if (count > 0 && (long) dirWord + dirWords > descWord) {
                    throw new IllegalArgumentException("WIDE directory overlaps descriptor");
                }
                return new int[] {dirWord, count};
            }
            throw new IllegalArgumentException("expected flat container");
        }

        private int slotKind(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            if ((s >>> 31) == 0) return KIND_UINT;
            if ((s >>> 29) == 7) return KIND_NEG;
            if ((s >>> 30) == 2) return KIND_BYTES;
            if ((s >>> 28) == 0xC) {
                switch ((s >>> 26) & 3) {
                    case CKIND_LIST: return KIND_LIST;
                    case CKIND_SET: return KIND_SET;
                    case CKIND_MAP: return KIND_MAP;
                    case CKIND_TAGGED: return KIND_TAGGED;
                    default: throw new IllegalArgumentException("invalid container kind");
                }
            }
            // 0xD extension
            switch ((s >>> 24) & 0xF) {
                case EXT_INLINE_B0:
                case EXT_INLINE_B1:
                case EXT_INLINE_B2:
                case EXT_INLINE_B3:
                    return KIND_BYTES;
                case EXT_REF:
                    return KIND_EXT_REF;
                case EXT_VEC:
                    return KIND_VEC;
                case EXT_NEG_SLICE:
                    return KIND_NEG;
                case EXT_UINT_SLICE:
                    return KIND_UINT;
                case EXT_FLOAT_SLICE: {
                    int blen = (s >>> 14) & 0x3FF;
                    if (blen == 4) return KIND_F32;
                    if (blen == 8) return KIND_F64;
                    throw new IllegalArgumentException("invalid FLOAT_SLICE length");
                }
                case EXT_NONE:
                    if (s != SLOT_NONE) throw new IllegalArgumentException("invalid NONE slot");
                    return KIND_NONE;
                case EXT_FALSE:
                    if (s != SLOT_FALSE) throw new IllegalArgumentException("invalid FALSE slot");
                    return KIND_BOOL;
                case EXT_TRUE:
                    if (s != SLOT_TRUE) throw new IllegalArgumentException("invalid TRUE slot");
                    return KIND_BOOL;
                case EXT_WIDE: {
                    int[] wd = readWideDesc(baseWord, wordIdx);
                    switch (wd[0]) {
                        case WIDE_SLICE: return KIND_BYTES;
                        case WIDE_LIST: return KIND_LIST;
                        case WIDE_SET: return KIND_SET;
                        case WIDE_MAP: return KIND_MAP;
                        case WIDE_TAGGED: return KIND_TAGGED;
                        case WIDE_UINT_SLICE: return KIND_UINT;
                        case WIDE_NEG_SLICE: return KIND_NEG;
                        case WIDE_FLOAT_SLICE:
                            if (wd[2] == 4) return KIND_F32;
                            if (wd[2] == 8) return KIND_F64;
                            throw new IllegalArgumentException("invalid WIDE FLOAT_SLICE length");
                        case WIDE_VEC: return KIND_VEC;
                        default:
                            throw new IllegalArgumentException("invalid WIDE kind");
                    }
                }
                default:
                    throw new IllegalArgumentException("unsupported flat extension opcode");
            }
        }

        private int[] primitiveSliceSpan(int baseWord, int wordIdx, int expectedOp, int expectedWide) {
            int s = word(wordIdx);
            if ((s >>> 24) == (0xD0 | expectedOp)) {
                int blen = (s >>> 14) & 0x3FF;
                int rel = s & 0x3FFF;
                int off = backwardSliceOffset(baseWord, rel, blen);
                return new int[] {off, blen};
            }
            if ((s >>> 24) == (0xD0 | EXT_WIDE)) {
                int[] wd = readWideDesc(baseWord, wordIdx);
                if (wd[0] != expectedWide) {
                    throw new IllegalArgumentException("WIDE primitive kind mismatch");
                }
                int descWord = wd[3];
                int off = backwardSliceOffset(descWord, descWord - wd[1], wd[2]);
                return new int[] {off, wd[2]};
            }
            throw new IllegalArgumentException("expected primitive slice");
        }

        private long readU64Raw(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            if ((s >>> 31) == 0) {
                return s & 0xffff_ffffL;
            }
            int[] span = primitiveSliceSpan(baseWord, wordIdx, EXT_UINT_SLICE, WIDE_UINT_SLICE);
            int off = span[0];
            int len = span[1];
            if (len == 4) {
                long v = readLeIntAt(off) & 0xffff_ffffL;
                if (v < (1L << 31)) throw new IllegalArgumentException("non-canonical UINT_SLICE(4)");
                return v;
            }
            if (len == 8) {
                long v = readLeLongAt(off);
                if (Long.compareUnsigned(v, 0xffff_ffffL) <= 0) {
                    throw new IllegalArgumentException("non-canonical UINT_SLICE(8)");
                }
                return v;
            }
            throw new IllegalArgumentException("invalid UINT_SLICE width");
        }

        private long readSignedU64(int baseWord, int wordIdx) {
            long u = readU64Raw(baseWord, wordIdx);
            if (u < 0L) {
                throw new IllegalArgumentException("flat integer outside signed 64-bit range");
            }
            return u;
        }

        private long readNegI64(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            if ((s >>> 29) == 7) {
                return s; // sign-extended i32 in -536870912..-1
            }
            int[] span = primitiveSliceSpan(baseWord, wordIdx, EXT_NEG_SLICE, WIDE_NEG_SLICE);
            int off = span[0];
            int len = span[1];
            if (len == 4) {
                long v = readLeIntAt(off);
                if (v >= -(1L << 29)) throw new IllegalArgumentException("non-canonical NEG_SLICE(4)");
                return v;
            }
            if (len == 8) {
                long v = readLeLongAt(off);
                if (v >= Integer.MIN_VALUE) throw new IllegalArgumentException("non-canonical NEG_SLICE(8)");
                return v;
            }
            throw new IllegalArgumentException("invalid NEG_SLICE width");
        }

        private float readF32(int baseWord, int wordIdx) {
            int[] span = primitiveSliceSpan(baseWord, wordIdx, EXT_FLOAT_SLICE, WIDE_FLOAT_SLICE);
            if (span[1] != 4) throw new IllegalArgumentException("expected f32 slice");
            return Float.intBitsToFloat(readLeIntAt(span[0]));
        }

        private double readF64(int baseWord, int wordIdx) {
            int[] span = primitiveSliceSpan(baseWord, wordIdx, EXT_FLOAT_SLICE, WIDE_FLOAT_SLICE);
            if (span[1] != 8) throw new IllegalArgumentException("expected f64 slice");
            return Double.longBitsToDouble(readLeLongAt(span[0]));
        }

        private byte[] readBytes(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            if ((s >>> 26) == 0x34) {
                int len = (s >>> 24) & 3;
                if (len < 3 && ((s & 0x00FF_FFFF) >>> (len * 8)) != 0) {
                    throw new IllegalArgumentException("non-zero padding in inline bytes");
                }
                byte[] out = new byte[len];
                int off = wordIdx * 4;
                System.arraycopy(buf, off, out, 0, len);
                return out;
            }
            if ((s >>> 30) == 2) {
                int rel = (s >>> 16) & 0x3FFF;
                int len = s & 0xFFFF;
                if (len < 4) throw new IllegalArgumentException("non-canonical SLICE len < 4");
                int off = backwardSliceOffset(baseWord, rel, len);
                byte[] out = new byte[len];
                System.arraycopy(buf, off, out, 0, len);
                return out;
            }
            if ((s >>> 24) == (0xD0 | EXT_WIDE)) {
                int[] wd = readWideDesc(baseWord, wordIdx);
                if (wd[0] != WIDE_SLICE) throw new IllegalArgumentException("expected WIDE SLICE");
                int descWord = wd[3];
                int off = backwardSliceOffset(descWord, descWord - wd[1], wd[2]);
                byte[] out = new byte[wd[2]];
                System.arraycopy(buf, off, out, 0, wd[2]);
                return out;
            }
            throw new IllegalArgumentException("expected bytes slot");
        }

        private void validateVec(int baseWord, int wordIdx) {
            int s = word(wordIdx);
            int descWord;
            if ((s >>> 24) == (0xD0 | EXT_VEC)) {
                int rel = s & 0x3FFF;
                if (rel <= 0 || rel > baseWord) {
                    throw new IllegalArgumentException("VEC descriptor out of bounds");
                }
                descWord = baseWord - rel;
                if (descWord + 3 > baseWord) {
                    throw new IllegalArgumentException("VEC descriptor overlaps directory");
                }
            } else if ((s >>> 24) == (0xD0 | EXT_WIDE)) {
                int[] wd = readWideDesc(baseWord, wordIdx);
                if (wd[0] != WIDE_VEC) {
                    throw new IllegalArgumentException("expected WIDE VEC");
                }
                descWord = wd[1];
                if (descWord + 3 > wd[3]) {
                    throw new IllegalArgumentException("WIDE VEC descriptor overlaps WIDE desc");
                }
            } else {
                throw new IllegalArgumentException("expected VEC");
            }
            int dataRel = word(descWord);
            long count = word(descWord + 1) & 0xffff_ffffL;
            long stride = word(descWord + 2) & 0xffff_ffffL;
            if (stride == 0L) {
                throw new IllegalArgumentException("VEC stride must be > 0");
            }
            long total = stride * count;
            if (count > 0 && total / count != stride) {
                throw new IllegalArgumentException("VEC size overflow");
            }
            if (total == 0L) {
                if (dataRel != 0) throw new IllegalArgumentException("empty VEC must have data_rel=0");
                return;
            }
            if (total > Integer.MAX_VALUE || dataRel <= 0) {
                throw new IllegalArgumentException("VEC data out of bounds");
            }
            backwardSliceOffset(descWord, dataRel, (int) total);
        }

        private boolean readBool(int wordIdx) {
            int s = word(wordIdx);
            if (s == SLOT_FALSE) return false;
            if (s == SLOT_TRUE) return true;
            throw new IllegalArgumentException("expected boolean slot");
        }

        private void validateKeyKind(int baseWord, int wordIdx) {
            int k = slotKind(baseWord, wordIdx);
            if (k != KIND_UINT && k != KIND_NEG && k != KIND_BYTES && k != KIND_BOOL) {
                throw new IllegalArgumentException("invalid flat MAP/SET key type");
            }
        }

        private int keyRank(int kind) {
            switch (kind) {
                case KIND_NEG: return 0;
                case KIND_UINT: return 1;
                case KIND_BYTES: return 2;
                case KIND_BOOL: return 3;
                default: throw new IllegalArgumentException("invalid flat key kind");
            }
        }

        private int compareKeys(int baseWord, int wordA, int wordB) {
            int ka = slotKind(baseWord, wordA);
            int kb = slotKind(baseWord, wordB);
            int ra = keyRank(ka);
            int rb = keyRank(kb);
            if (ra != rb) return Integer.compare(ra, rb);
            switch (ra) {
                case 0:
                    return Long.compare(readNegI64(baseWord, wordA), readNegI64(baseWord, wordB));
                case 1:
                    return Long.compareUnsigned(readU64Raw(baseWord, wordA), readU64Raw(baseWord, wordB));
                case 2:
                    return compareUnsignedBytes(readBytes(baseWord, wordA), readBytes(baseWord, wordB));
                case 3:
                    return Boolean.compare(readBool(wordA), readBool(wordB));
                default:
                    throw new IllegalArgumentException("invalid flat key kind");
            }
        }

        private void validateLeafSlot(int baseWord, int wordIdx) {
            int k = slotKind(baseWord, wordIdx);
            switch (k) {
                case KIND_UINT:
                    readU64Raw(baseWord, wordIdx);
                    return;
                case KIND_NEG:
                    readNegI64(baseWord, wordIdx);
                    return;
                case KIND_F32:
                    readF32(baseWord, wordIdx);
                    return;
                case KIND_F64:
                    readF64(baseWord, wordIdx);
                    return;
                case KIND_BYTES:
                    readBytes(baseWord, wordIdx);
                    return;
                case KIND_NONE:
                case KIND_BOOL:
                    return;
                case KIND_VEC:
                    validateVec(baseWord, wordIdx);
                    return;
                case KIND_EXT_REF:
                default:
                    throw new IllegalArgumentException("unsupported flat leaf slot");
            }
        }

        /** Iteratively validate any Part 2 subtree (zero recursion), used to safely skip unknown fields. */
        private void validateSubtree(int startBase, int startWord, int startDepth) {
            int[] fKind = new int[MAX_DEPTH + 1];
            int[] fDir = new int[MAX_DEPTH + 1];
            int[] fCount = new int[MAX_DEPTH + 1];
            int[] fIdx = new int[MAX_DEPTH + 1];
            int[] fPrevTag = new int[MAX_DEPTH + 1];
            int depth = 0;
            int pendingBase = startBase;
            int pendingWord = startWord;

            while (true) {
                int baseWord;
                int wordIdx;
                if (pendingWord >= 0) {
                    baseWord = pendingBase;
                    wordIdx = pendingWord;
                    pendingWord = -1;
                } else {
                    if (depth == 0) return;
                    int top = depth - 1;
                    if (fIdx[top] >= fCount[top]) {
                        depth--;
                        continue;
                    }
                    int i = fIdx[top]++;
                    int dir = fDir[top];
                    baseWord = dir;
                    switch (fKind[top]) {
                        case KIND_LIST:
                            wordIdx = dir + i;
                            break;
                        case KIND_SET: {
                            wordIdx = dir + i;
                            validateKeyKind(dir, wordIdx);
                            validateLeafSlot(dir, wordIdx);
                            if (sorted && i > 0 && compareKeys(dir, dir + i - 1, wordIdx) >= 0) {
                                throw new IllegalArgumentException("unsorted or duplicate SET key");
                            }
                            break;
                        }
                        case KIND_MAP: {
                            int kw = dir + 2 * i;
                            checkItem(startDepth + depth);
                            validateKeyKind(dir, kw);
                            validateLeafSlot(dir, kw);
                            if (sorted && i > 0 && compareKeys(dir, dir + 2 * (i - 1), kw) >= 0) {
                                throw new IllegalArgumentException("unsorted or duplicate MAP key");
                            }
                            wordIdx = kw + 1;
                            break;
                        }
                        case KIND_TAGGED: {
                            int tw = dir + 2 * i;
                            checkItem(startDepth + depth);
                            int raw = word(tw);
                            if ((raw >>> 31) != 0 || raw <= 0 || raw > MAX_TAG || (sorted && raw <= fPrevTag[top])) {
                                throw new IllegalArgumentException("invalid TAGGED key ordering");
                            }
                            fPrevTag[top] = raw;
                            wordIdx = tw + 1;
                            break;
                        }
                        default:
                            throw new IllegalArgumentException("invalid validation frame");
                    }
                }

                checkItem(startDepth + depth);
                int k = slotKind(baseWord, wordIdx);
                switch (k) {
                    case KIND_LIST:
                    case KIND_SET:
                    case KIND_MAP:
                    case KIND_TAGGED: {
                        int ck = k == KIND_LIST ? CKIND_LIST
                                : k == KIND_SET ? CKIND_SET
                                : k == KIND_MAP ? CKIND_MAP
                                : CKIND_TAGGED;
                        int[] bounds = dirBounds(baseWord, wordIdx, ck);
                        checkContainer(bounds[1]);
                        if (bounds[1] > 0) {
                            if (startDepth + depth >= MAX_DEPTH) {
                                throw new IllegalArgumentException("flat nesting limit");
                            }
                            fKind[depth] = k;
                            fDir[depth] = bounds[0];
                            fCount[depth] = bounds[1];
                            fIdx[depth] = 0;
                            fPrevTag[depth] = 0;
                            depth++;
                        }
                        break;
                    }
                    default:
                        validateLeafSlot(baseWord, wordIdx);
                        break;
                }
            }
        }

        private static boolean isKnownEnvelopeTag(long raw) {
            return raw == 1 || raw == 2 || raw == 3 || raw == 5
                    || raw == 6 || raw == 7 || raw == 8 || raw == 9 || raw == 10
                    || raw == 12 || raw == 13 || raw == 14;
        }

        Map<Object, Object> readEnvelopeMap() {
            int rootWord = rootWordIdx;
            checkItem(0);
            int k = slotKind(rootWord, rootWord);
            Map<Object, Object> known = new LinkedHashMap<>();

            if (k == KIND_TAGGED) {
                int[] bounds = dirBounds(rootWord, rootWord, CKIND_TAGGED);
                int dir = bounds[0];
                int count = bounds[1];
                checkContainer(count);
                int prevTag = 0;
                for (int i = 0; i < count; i++) {
                    int tw = dir + 2 * i;
                    checkItem(1);
                    int tag = word(tw);
                    if ((tag >>> 31) != 0 || tag <= 0 || tag > MAX_TAG || (sorted && tag <= prevTag)) {
                        throw new IllegalArgumentException("TAGGED keys must be 1..2^29-1 and strictly ascending");
                    }
                    prevTag = tag;
                    int vw = tw + 1;
                    if (isKnownEnvelopeTag(tag)) {
                        known.put((long) tag, readGenericValue(dir, vw, 1));
                    } else {
                        validateSubtree(dir, vw, 1);
                    }
                }
                return known;
            }

            if (k == KIND_MAP) {
                int[] bounds = dirBounds(rootWord, rootWord, CKIND_MAP);
                int dir = bounds[0];
                int count = bounds[1];
                checkContainer(count);
                for (int i = 0; i < count; i++) {
                    int kw = dir + 2 * i;
                    checkItem(1);
                    int kk = slotKind(dir, kw);
                    if (kk != KIND_UINT && kk != KIND_NEG) {
                        throw new IllegalArgumentException("record envelope keys must be integers");
                    }
                    validateLeafSlot(dir, kw);
                    if (sorted && i > 0 && compareKeys(dir, dir + 2 * (i - 1), kw) >= 0) {
                        throw new IllegalArgumentException("unsorted or duplicate flat map key");
                    }
                    int vw = kw + 1;
                    if (kk == KIND_UINT) {
                        long raw = readU64Raw(dir, kw);
                        if (raw >= 0L && isKnownEnvelopeTag(raw)) {
                            known.put(raw, readGenericValue(dir, vw, 1));
                            continue;
                        }
                    }
                    validateSubtree(dir, vw, 1);
                }
                return known;
            }

            throw new IllegalArgumentException("tagged record must be a flat TAGGED or MAP");
        }

        Object readGenericRoot() {
            return readGenericValue(rootWordIdx, rootWordIdx, 0);
        }

        private Object readGenericValue(int baseWord, int wordIdx, int depth) {
            checkItem(depth);
            int k = slotKind(baseWord, wordIdx);
            switch (k) {
                case KIND_UINT:
                    return Long.valueOf(readSignedU64(baseWord, wordIdx));
                case KIND_NEG:
                    return Long.valueOf(readNegI64(baseWord, wordIdx));
                case KIND_F32:
                    return Float.valueOf(readF32(baseWord, wordIdx));
                case KIND_F64:
                    return Double.valueOf(readF64(baseWord, wordIdx));
                case KIND_BYTES:
                    return decodeStringOrBytes(readBytes(baseWord, wordIdx));
                case KIND_NONE:
                    return null;
                case KIND_BOOL:
                    return Boolean.valueOf(readBool(wordIdx));
                case KIND_LIST: {
                    int[] bounds = dirBounds(baseWord, wordIdx, CKIND_LIST);
                    int dir = bounds[0];
                    int count = bounds[1];
                    checkContainer(count);
                    ArrayList<Object> list = new ArrayList<>(count);
                    for (int i = 0; i < count; i++) {
                        list.add(readGenericValue(dir, dir + i, depth + 1));
                    }
                    return list;
                }
                case KIND_TAGGED: {
                    int[] bounds = dirBounds(baseWord, wordIdx, CKIND_TAGGED);
                    int dir = bounds[0];
                    int count = bounds[1];
                    checkContainer(count);
                    LinkedHashMap<Object, Object> map = new LinkedHashMap<>();
                    int prevTag = 0;
                    for (int i = 0; i < count; i++) {
                        int tw = dir + 2 * i;
                        checkItem(depth + 1);
                        int tag = word(tw);
                        if ((tag >>> 31) != 0 || tag <= 0 || tag > MAX_TAG || (sorted && tag <= prevTag)) {
                            throw new IllegalArgumentException("TAGGED keys must be 1..2^29-1 and strictly ascending");
                        }
                        prevTag = tag;
                        map.put((long) tag, readGenericValue(dir, tw + 1, depth + 1));
                    }
                    return map;
                }
                case KIND_MAP: {
                    int[] bounds = dirBounds(baseWord, wordIdx, CKIND_MAP);
                    int dir = bounds[0];
                    int count = bounds[1];
                    checkContainer(count);
                    LinkedHashMap<Object, Object> map = new LinkedHashMap<>();
                    for (int i = 0; i < count; i++) {
                        int kw = dir + 2 * i;
                        validateKeyKind(dir, kw);
                        if (sorted && i > 0 && compareKeys(dir, dir + 2 * (i - 1), kw) >= 0) {
                            throw new IllegalArgumentException("unsorted or duplicate flat map key");
                        }
                        Object key = readGenericValue(dir, kw, depth + 1);
                        map.put(key, readGenericValue(dir, kw + 1, depth + 1));
                    }
                    return map;
                }
                default:
                    throw new IllegalArgumentException("unsupported flat slot kind");
            }
        }

        Bundle readBundleRoot() {
            int rootWord = rootWordIdx;
            checkItem(0);
            int k = slotKind(rootWord, rootWord);
            if (k != KIND_MAP && k != KIND_TAGGED) {
                throw new IllegalArgumentException("flat message must be a map");
            }
            return readBundleMap(rootWord, rootWord, k, 0);
        }

        private Bundle readBundleMap(int baseWord, int wordIdx, int k, int depth) {
            int ck = k == KIND_TAGGED ? CKIND_TAGGED : CKIND_MAP;
            int[] bounds = dirBounds(baseWord, wordIdx, ck);
            int dir = bounds[0];
            int count = bounds[1];
            checkContainer(count);
            if (k == KIND_TAGGED && count > 0) {
                throw new IllegalArgumentException("flat Bundle map keys must be bytes/text");
            }
            Bundle bundle = new Bundle();
            for (int i = 0; i < count; i++) {
                int kw = dir + 2 * i;
                checkItem(depth + 1);
                if (slotKind(dir, kw) != KIND_BYTES) {
                    throw new IllegalArgumentException("flat map key must be bytes/text");
                }
                if (sorted && i > 0 && compareKeys(dir, dir + 2 * (i - 1), kw) >= 0) {
                    throw new IllegalArgumentException("unsorted or duplicate flat map key");
                }
                String key = decodeUtf8(readBytes(dir, kw));
                if (bundle.containsKey(key)) {
                    throw new IllegalArgumentException("duplicate flat map key");
                }
                put(bundle, key, readBundleValue(dir, kw + 1, depth + 1));
            }
            return bundle;
        }

        private Object readBundleValue(int baseWord, int wordIdx, int depth) {
            checkItem(depth);
            int k = slotKind(baseWord, wordIdx);
            switch (k) {
                case KIND_UINT:
                    return integer(readSignedU64(baseWord, wordIdx));
                case KIND_NEG:
                    return integer(readNegI64(baseWord, wordIdx));
                case KIND_F32:
                    return Float.valueOf(readF32(baseWord, wordIdx));
                case KIND_F64:
                    return Double.valueOf(readF64(baseWord, wordIdx));
                case KIND_BYTES:
                    return decodeStringOrBytes(readBytes(baseWord, wordIdx));
                case KIND_NONE:
                    return null;
                case KIND_BOOL:
                    return Boolean.valueOf(readBool(wordIdx));
                case KIND_LIST: {
                    int[] bounds = dirBounds(baseWord, wordIdx, CKIND_LIST);
                    int dir = bounds[0];
                    int count = bounds[1];
                    checkContainer(count);
                    if (count == 0) return new ArrayList<String>();
                    Object[] raw = new Object[count];
                    boolean allStrings = true, allInts = true, allLongs = true, allBundles = true;
                    for (int i = 0; i < count; i++) {
                        Object item = readBundleValue(dir, dir + i, depth + 1);
                        raw[i] = item;
                        if (!(item instanceof String)) allStrings = false;
                        if (!(item instanceof Integer)) allInts = false;
                        if (!(item instanceof Integer || item instanceof Long)) allLongs = false;
                        if (!(item instanceof Bundle)) allBundles = false;
                    }
                    if (allStrings) {
                        ArrayList<String> outList = new ArrayList<>(count);
                        for (Object o : raw) outList.add((String) o);
                        return outList;
                    }
                    if (allInts) {
                        int[] outArr = new int[count];
                        for (int i = 0; i < count; i++) outArr[i] = (Integer) raw[i];
                        return outArr;
                    }
                    if (allLongs) {
                        long[] outArr = new long[count];
                        for (int i = 0; i < count; i++) outArr[i] = ((Number) raw[i]).longValue();
                        return outArr;
                    }
                    if (allBundles) {
                        ArrayList<Bundle> outList = new ArrayList<>(count);
                        for (Object o : raw) outList.add((Bundle) o);
                        return outList;
                    }
                    throw new IllegalArgumentException("flat Bundle list must be homogeneous String/int/long/Bundle");
                }
                case KIND_MAP:
                    return readBundleMap(baseWord, wordIdx, KIND_MAP, depth);
                default:
                    throw new IllegalArgumentException("unsupported flat Bundle value kind");
            }
        }

        private Object integer(long value) {
            if (value >= Integer.MIN_VALUE && value <= Integer.MAX_VALUE) {
                return Integer.valueOf((int) value);
            }
            return Long.valueOf(value);
        }

        @SuppressWarnings("unchecked")
        private void put(Bundle bundle, String key, Object value) {
            if (value == null) bundle.putString(key, null);
            else if (value instanceof String) bundle.putString(key, (String) value);
            else if (value instanceof Boolean) bundle.putBoolean(key, (Boolean) value);
            else if (value instanceof Integer) bundle.putInt(key, (Integer) value);
            else if (value instanceof Long) bundle.putLong(key, (Long) value);
            else if (value instanceof Float) bundle.putFloat(key, (Float) value);
            else if (value instanceof Double) bundle.putDouble(key, (Double) value);
            else if (value instanceof byte[]) bundle.putByteArray(key, (byte[]) value);
            else if (value instanceof int[]) bundle.putIntArray(key, (int[]) value);
            else if (value instanceof long[]) bundle.putLongArray(key, (long[]) value);
            else if (value instanceof Bundle) bundle.putBundle(key, (Bundle) value);
            else if (value instanceof ArrayList<?>) {
                ArrayList<?> list = (ArrayList<?>) value;
                if (!list.isEmpty() && list.get(0) instanceof Bundle) {
                    bundle.putParcelableArrayList(key, (ArrayList<Bundle>) list);
                } else {
                    bundle.putStringArrayList(key, (ArrayList<String>) list);
                }
            }
            else throw new IllegalArgumentException("unsupported decoded flat value");
        }
    }
}
