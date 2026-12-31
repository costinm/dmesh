package com.github.costinm.dmesh;

import org.junit.Test;
import android.os.Bundle;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import static org.junit.Assert.*;

public class CborMessageCodecTest {
    private static byte[] words(int... ws) {
        byte[] out = new byte[ws.length * 4];
        for (int i = 0; i < ws.length; i++) {
            int w = ws[i];
            int off = i * 4;
            out[off] = (byte) (w & 0xff);
            out[off + 1] = (byte) ((w >>> 8) & 0xff);
            out[off + 2] = (byte) ((w >>> 16) & 0xff);
            out[off + 3] = (byte) ((w >>> 24) & 0xff);
        }
        return out;
    }

    private static int readWord(byte[] buf, int wordIdx) {
        int off = wordIdx * 4;
        return (buf[off] & 0xff)
                | ((buf[off + 1] & 0xff) << 8)
                | ((buf[off + 2] & 0xff) << 16)
                | ((buf[off + 3] & 0xff) << 24);
    }

    private static void invalid(byte[] flat) {
        try { CborMessageCodec.decodeValue(flat); fail("expected failure"); }
        catch (IllegalArgumentException expected) { }
    }

    @Test public void specWorkedExample72Bytes() {
        // Exact 72-byte (18-word) worked example from fval SPEC.md §2.4:
        // TAGGED { 1: 42, 2: ["a", "bb", 99], 5: {"host": "esp32c6", "port": 5227} }
        Map<Object, Object> inner = new LinkedHashMap<>();
        inner.put("host", "esp32c6");
        inner.put("port", 5227);
        Map<Object, Object> root = new LinkedHashMap<>();
        root.put(1, 42);
        root.put(2, Arrays.asList("a", "bb", 99));
        root.put(5, inner);

        byte[] expected = words(
                0xD100_0061, // 0: "a"
                0xD200_6262, // 1: "bb"
                0x0000_0063, // 2: 99
                0x7473_6f68, // 3: "host"
                0x3370_7365, // 4: "esp3"
                0x0036_6332, // 5: "2c6\0"
                0x7472_6f70, // 6: "port"
                0x8004_0004, // 7: SLICE(rel=4 -> word 3, len=4) -> "host"
                0x8003_0007, // 8: SLICE(rel=3 -> word 4, len=7) -> "esp32c6"
                0x8001_0004, // 9: SLICE(rel=1 -> word 6, len=4) -> "port"
                0x0000_146B, // 10: 5227
                0x0000_0001, // 11: tag 1
                0x0000_002A, // 12: 42
                0x0000_0002, // 13: tag 2
                0xC000_B003, // 14: LIST(rel=11 -> word 0, cnt=3)
                0x0000_0005, // 15: tag 5
                0xC800_4002, // 16: MAP(rel=4 -> word 7, cnt=2)
                0xCC80_0003  // 17: TAGGED root footer (SORTED, cnt=3)
        );
        byte[] actual = CborMessageCodec.encodeValue(root);
        assertEquals(72, actual.length);
        assertArrayEquals(expected, actual);

        @SuppressWarnings("unchecked")
        Map<Object, Object> decoded = (Map<Object, Object>) CborMessageCodec.decodeValue(actual);
        assertEquals(42L, decoded.get(1L));
        assertEquals(Arrays.asList("a", "bb", 99L), decoded.get(2L));
        @SuppressWarnings("unchecked")
        Map<Object, Object> decodedInner = (Map<Object, Object>) decoded.get(5L);
        assertEquals("esp32c6", decodedInner.get("host"));
        assertEquals(5227L, decodedInner.get("port"));
    }

    @Test public void batteryCrossLanguageVector() {
        // Must match Rust fval::flat::Builder output in crates/dmesh-android/src/power.rs byte-for-byte.
        Bundle state = new Bundle();
        state.putInt("battery_percent", 67);
        state.putBoolean("charging", true);
        state.putLong("idle_ms", 1200);
        byte[] actual = CborMessageCodec.encodeBundle(state);
        byte[] expected = words(
                0x7474_6162, // 0: "batt"
                0x5f79_7265, // 1: "ery_"
                0x6372_6570, // 2: "perc"
                0x0074_6e65, // 3: "ent\0"
                0x7261_6863, // 4: "char"
                0x676e_6967, // 5: "ging" (8B-aligned at word 4!)
                0x656c_6469, // 6: "idle"
                0x0073_6d5f, // 7: "_ms\0"
                0x8008_000F, // 8: SLICE(rel=8 -> word 0, len=15) -> "battery_percent"
                0x0000_0043, // 9: 67
                0x8004_0008, // 10: SLICE(rel=4 -> word 4, len=8) -> "charging"
                0xDD00_0000, // 11: TRUE
                0x8002_0007, // 12: SLICE(rel=2 -> word 6, len=7) -> "idle_ms"
                0x0000_04B0, // 13: 1200
                0xC880_0003  // 14: MAP root footer (SORTED, cnt=3)
        );
        assertArrayEquals(expected, actual);
    }

    @Test public void integerBoundaries() {
        long[] values = {
                0L, 59L, 60L, 0x7FFF_FFFFL, 0x8000_0000L, 0xFFFF_FFFFL,
                0x1_0000_0000L, Long.MAX_VALUE,
                -1L, -(1L << 29), -(1L << 29) - 1L, Integer.MIN_VALUE,
                (long) Integer.MIN_VALUE - 1L, Long.MIN_VALUE
        };
        int prev = 0xDF80_0000; // SLOT_AT_PREV | ROOT_FLAG_SORTED
        byte[][] expected = {
                words(0, prev),
                words(59, prev),
                words(60, prev),
                words(0x7FFF_FFFF, prev),
                words(0x8000_0000, 0xD901_0001, prev),
                words(0xFFFF_FFFF, 0xD901_0001, prev),
                words(0x0000_0000, 0x0000_0001, 0xD902_0002, prev),
                words(0xFFFF_FFFF, 0x7FFF_FFFF, 0xD902_0002, prev),
                words(0xFFFF_FFFF, prev),
                words(0xE000_0000, prev),
                words(0xDFFF_FFFF, 0xD801_0001, prev),
                words(0x8000_0000, 0xD801_0001, prev),
                words(0x7FFF_FFFF, 0xFFFF_FFFF, 0xD802_0002, prev),
                words(0x0000_0000, 0x8000_0000, 0xD802_0002, prev)
        };
        for (int i = 0; i < values.length; i++) {
            assertArrayEquals("encode " + values[i], expected[i], CborMessageCodec.encodeValue(values[i]));
            assertEquals("decode " + values[i], values[i], CborMessageCodec.decodeValue(expected[i]));
        }
        // Unsigned >= 2^63 rejected by decodeValue (Java Long is signed).
        invalid(words(0x0000_0000, 0x8000_0000, 0xD902_0002, prev));
        invalid(words(0xFFFF_FFFF, 0xFFFF_FFFF, 0xD902_0002, prev));
        // Non-canonical slice widths rejected.
        invalid(words(0x7FFF_FFFF, 0xD901_0001, prev)); // fits inline uint
        invalid(words(0xFFFF_FFFF, 0x0000_0000, 0xD902_0002, prev)); // fits 4-byte uint
        invalid(words(0xE000_0000, 0xD801_0001, prev)); // fits inline neg
        invalid(words(0x8000_0000, 0xFFFF_FFFF, 0xD802_0002, prev)); // fits 4-byte neg
        invalid(words(0x0000_0000, 0xD900_8001, prev)); // width 2 invalid
        try { CborMessageCodec.encodeValue(new java.math.BigInteger("1")); fail(); } catch (IllegalArgumentException expectedEx) { }
        try { CborMessageCodec.encodeValue(new java.math.BigDecimal("1")); fail(); } catch (IllegalArgumentException expectedEx) { }
    }

    @Test public void strictTypesAndMalformed() {
        int prev = 0xDF80_0000;
        assertNull(CborMessageCodec.decodeValue(words(0xDB00_0000, prev)));
        assertEquals(false, CborMessageCodec.decodeValue(words(0xDC00_0000, prev)));
        assertEquals(true, CborMessageCodec.decodeValue(words(0xDD00_0000, prev)));
        assertEquals("", CborMessageCodec.decodeValue(words(0xD000_0000, prev)));
        assertArrayEquals(new byte[] {(byte) 0xf7}, (byte[]) CborMessageCodec.decodeValue(words(0xD100_00F7, prev)));
        assertArrayEquals(new byte[] {0x01, 0x02}, (byte[]) CborMessageCodec.decodeValue(words(0xD200_0201, prev)));
        assertEquals("a", CborMessageCodec.decodeValue(words(0xD100_0061, prev)));
        assertArrayEquals(words(0x0000_0000, 0x3FF8_0000, 0xDA02_0002, prev), CborMessageCodec.encodeValue(1.5));
        assertEquals(1.5, CborMessageCodec.decodeValue(words(0x0000_0000, 0x3FF8_0000, 0xDA02_0002, prev)));
        assertArrayEquals(words(0x3FC0_0000, 0xDA01_0001, prev), CborMessageCodec.encodeValue(1.5f));
        assertEquals(1.5f, CborMessageCodec.decodeValue(words(0x3FC0_0000, 0xDA01_0001, prev)));

        // Malformed / unaligned / non-canonical / out-of-bounds Part 2 buffers
        invalid(new byte[0]);
        invalid(new byte[] {1, 2, 3});
        invalid(words(0xDB00_0001, prev)); // non-zero low bits in NONE
        invalid(words(0xDC00_0001, prev)); // non-zero low bits in FALSE
        invalid(words(0xDD00_0001, prev)); // non-zero low bits in TRUE
        invalid(words(0xD100_0161, prev)); // non-zero padding in INLINE_B1
        invalid(words(0xDF00_0000)); // SLOT_AT_PREV with no previous slot
        invalid(words(0xDF00_0000, prev)); // reserved ext opcode in slot
        invalid(words(0x8000_0004, prev)); // SLICE rel=0
        invalid(words(0x8002_0004, prev)); // SLICE rel > wordIdx
        invalid(words(0x1122_3344, 0x8001_0003, prev)); // SLICE len < 4
        invalid(words(0x1122_3344, 0x8001_0005, prev)); // SLICE overflows slot
        invalid(words(0xC000_1000, 0xC000_0001)); // child empty LIST with rel != 0
        invalid(words(0xC000_0001)); // root LIST count > available words
        invalid(words(0x0000_0001, 0x0000_0001, 0x0000_0001, 0x0000_0002, 0xCC80_0002)); // duplicate TAGGED key (SORTED)
        invalid(words(0x0000_0000, 0x0000_0001, 0xCC80_0001)); // TAGGED key 0
        invalid(words(0xD100_0061, 0x0000_0001, 0xCC80_0001)); // non-uint TAGGED key
        invalid(words(0x0000_0001, 0x0000_0001, 0x0000_0001, 0x0000_0002, 0xC880_0002)); // duplicate MAP key (SORTED)
        invalid(words(0x0000_0002, 0x0000_0001, 0x0000_0001, 0x0000_0002, 0xC880_0002)); // unsorted MAP key (SORTED)
    }

    @Test public void wideSliceAndReachPromotion() {
        // Payload > 65532 B triggers WIDE SLICE promotion and round-trips identically.
        byte[] big = new byte[70_000];
        for (int i = 0; i < big.length; i++) big[i] = (byte) ((i * 31) & 0xff);
        byte[] flat = CborMessageCodec.encodeValue(big);
        int footer = readWord(flat, flat.length / 4 - 1);
        int rootSlot = readWord(flat, flat.length / 4 - 2);
        assertEquals(0xDF, (footer >>> 24) & 0xff); // SLOT_AT_PREV footer
        assertEquals(0xD6, (rootSlot >>> 24) & 0xff); // EXT_WIDE
        assertArrayEquals(big, (byte[]) CborMessageCodec.decodeValue(flat));
    }

    @Test public void limitsAndEnvelope() {
        // 35 nested lists exceed MAX_DEPTH = 32 on decode.
        int[] nestedWords = new int[36];
        nestedWords[0] = 0;
        for (int i = 1; i < nestedWords.length - 1; i++) {
            nestedWords[i] = 0xC000_1001; // LIST(rel=1, cnt=1)
        }
        nestedWords[nestedWords.length - 1] = 0xC000_0001; // LIST root footer (cnt=1)
        invalid(words(nestedWords));
        invalid(new byte[1024 * 1024 + 4]);

        Object value = 0L;
        for (int i = 0; i < 34; i++) value = Arrays.asList(value);
        try { CborMessageCodec.encodeValue(value); fail(); } catch (IllegalArgumentException expected) { }

        Envelope envelope = new Envelope();
        envelope.componentTag = 49L;
        envelope.methodName = "status";
        envelope.putField(1, "hello");
        envelope.putField(2, new byte[] {(byte) 0xf7});
        byte[] flat = envelope.encode();
        int footer = readWord(flat, flat.length / 4 - 1);
        assertEquals(0xCC, (footer >>> 24) & 0xfc); // TAGGED dir
        Envelope decoded = Envelope.decode(flat);
        assertEquals(envelope.componentTag, decoded.componentTag);
        assertEquals("status", decoded.methodName);
        assertEquals("hello", decoded.getField(1));
        assertArrayEquals(new byte[] {(byte) 0xf7}, (byte[]) decoded.getField(2));
    }

    @Test public void floatsAndNaNs() {
        int prev = 0xDF80_0000;
        assertEquals(Float.valueOf(1.5f), (Float) CborMessageCodec.decodeValue(words(0x3FC0_0000, 0xDA01_0001, prev)));
        assertEquals(Double.NEGATIVE_INFINITY, (Double) CborMessageCodec.decodeValue(words(0x0000_0000, 0xFFF0_0000, 0xDA02_0002, prev)), 0);
        assertTrue(Float.isNaN((Float) CborMessageCodec.decodeValue(words(0x7FC0_0000, 0xDA01_0001, prev))));
        assertTrue(Double.isNaN((Double) CborMessageCodec.decodeValue(words(0x0000_0000, 0x7FF8_0000, 0xDA02_0002, prev))));
        assertArrayEquals(words(0x7FC0_0000, 0xDA01_0001, prev), CborMessageCodec.encodeValue(Float.intBitsToFloat(0x7fc0_1234)));
        assertArrayEquals(words(0x0000_0000, 0x7FF8_0000, 0xDA02_0002, prev), CborMessageCodec.encodeValue(Double.longBitsToDouble(0x7ff8_1234_5678_9abcL)));
    }

    @Test public void duplicateAndSortedMapKeys() {
        Map<Object, Object> map = new LinkedHashMap<>();
        map.put(1, "a");
        map.put(1L, "b");
        try { CborMessageCodec.encodeValue(map); fail(); } catch (IllegalArgumentException expected) { }

        map.clear();
        map.put("a", 1);
        map.put(new byte[] {97}, 2);
        try { CborMessageCodec.encodeValue(map); fail(); } catch (IllegalArgumentException expected) { }

        map.clear();
        map.put("a", 1);
        map.put(new byte[] {0}, 2);
        assertEquals(2, ((Map<?, ?>) CborMessageCodec.decodeValue(CborMessageCodec.encodeValue(map))).size());

        // Unordered int keys fall back to sorted MAP (Neg < Uint < Bytes < Bool).
        map.clear();
        map.put("z", 3);
        map.put(2, "b");
        map.put(-5, "neg");
        map.put(1, "a");
        byte[] encoded = CborMessageCodec.encodeValue(map);
        int footer = readWord(encoded, encoded.length / 4 - 1);
        assertEquals(0xC8, (footer >>> 24) & 0xfc); // MAP dir
        @SuppressWarnings("unchecked")
        Map<Object, Object> decoded = (Map<Object, Object>) CborMessageCodec.decodeValue(encoded);
        assertEquals(Arrays.asList(-5L, 1L, 2L, "z"), Arrays.asList(decoded.keySet().toArray()));
    }

    @Test public void envelopeTagsAreExact() {
        // Unknown u64 >= 2^63 key in MAP is accepted and skipped.
        byte[] highKeyOnly = words(
                0xFFFF_FFFF, 0xFFFF_FFFF, // 0..1: u64::MAX
                0xD902_0002,              // 2: key 0 -> UINT_SLICE(8)
                0x0000_002A,              // 3: val 0 -> 42
                0xC880_0001               // 4: MAP root footer (SORTED, cnt=1)
        );
        assertNull(Envelope.decode(highKeyOnly).componentTag);

        // Known tag 1 = 49 + unknown u64::MAX key.
        byte[] knownAndHigh = words(
                0xFFFF_FFFF, 0xFFFF_FFFF, // 0..1: u64::MAX
                0x0000_0001,              // 2: key 0 -> 1 (dir_word = 2)
                0x0000_0031,              // 3: val 0 -> 49
                0xD902_0002,              // 4: key 1 -> UINT_SLICE(8, rel=2 -> word 0)
                0x0000_0000,              // 5: val 1 -> 0
                0xC880_0002               // 6: MAP root footer (SORTED, cnt=2)
        );
        assertEquals(Long.valueOf(49), Envelope.decode(knownAndHigh).componentTag);

        // Duplicate u64::MAX key rejected when SORTED flag is set.
        byte[] dupHigh = words(
                0xFFFF_FFFF, 0xFFFF_FFFF,
                0xD902_0002, 0x0000_0000,
                0xD902_0002, 0x0000_0000,
                0xC880_0002
        );
        try { Envelope.decode(dupHigh); fail(); } catch (IllegalArgumentException expected) { }

        // Non-integer key (bytes "a") in envelope MAP rejected.
        byte[] bytesKey = words(0xD100_0061, 0x0000_002A, 0xC880_0001);
        try { Envelope.decode(bytesKey); fail(); } catch (IllegalArgumentException expected) { }

        // Invalid TAGGED key 0 and descending TAGGED keys (with SORTED) rejected.
        try { Envelope.decode(words(0x0000_0000, 0x0000_0001, 0xCC80_0001)); fail(); } catch (IllegalArgumentException expected) { }
        try { Envelope.decode(words(0x0000_0002, 0x0000_0001, 0x0000_0001, 0x0000_0002, 0xCC80_0002)); fail(); } catch (IllegalArgumentException expected) { }
    }

    @Test public void bundleFloatRoundTrip() {
        Bundle data = new Bundle();
        data.putFloat("finite", 1.5f);
        data.putFloat("inf", Float.POSITIVE_INFINITY);
        data.putDouble("nan", Double.NaN);
        data.putDouble("negative", -2.25);
        Bundle root = new Bundle();
        root.putBundle("data", data);
        MeshStream decoded = CborMessageCodec.decode(CborMessageCodec.encodeBundle(root));
        assertEquals(1.5f, (Float) decoded.data.get("finite"), 0);
        assertEquals(Float.POSITIVE_INFINITY, (Float) decoded.data.get("inf"), 0);
        assertTrue(Double.isNaN((Double) decoded.data.get("nan")));
        assertEquals(-2.25, (Double) decoded.data.get("negative"), 0);

        // Unsigned >= 2^63 in Bundle value rejected.
        byte[] bigUintBundle = words(
                0x0000_0000, 0x8000_0000, // 0..1: 2^63
                0xD100_0078,              // 2: "x" (dir_word = 2)
                0xD902_0002,              // 3: UINT_SLICE(8, rel=2 -> word 0)
                0xC880_0001               // 4: MAP root footer (SORTED, cnt=1)
        );
        try { CborMessageCodec.decode(bigUintBundle); fail(); } catch (IllegalArgumentException expected) { }
    }

    @Test public void unknownExtendedFieldsAreSkipped() {
        // Unknown tag 100 holding VEC (2 x u32 = 8 bytes) is validated and skipped.
        byte[] withVec = words(
                0x0403_0201, 0x0807_0605, // 0..1: raw 8B payload
                0x0000_0002,              // 2: data_rel = 2 (word 0)
                0x0000_0002,              // 3: count = 2
                0x0000_0004,              // 4: stride = 4
                0x0000_0001,              // 5: tag 1 (dir_word = 5)
                0x0000_0031,              // 6: val 49
                0x0000_0064,              // 7: tag 100
                0xD500_0003,              // 8: VEC(rel=3 -> desc at word 2)
                0xCC80_0002               // 9: TAGGED root footer (SORTED, cnt=2)
        );
        assertEquals(Long.valueOf(49), Envelope.decode(withVec).componentTag);

        // Unknown tag 100 holding SET {1, 2} is validated and skipped.
        byte[] withSet = words(
                0x0000_0001, 0x0000_0002, // 0..1: SET dir
                0x0000_0001, 0x0000_0031, // 2..3: tag 1 -> 49 (dir_word = 2)
                0x0000_0064, 0xC400_2002, // 4..5: tag 100 -> SET(rel=2 -> word 0, cnt=2)
                0xCC80_0002               // 6: TAGGED root footer (SORTED, cnt=2)
        );
        assertEquals(Long.valueOf(49), Envelope.decode(withSet).componentTag);

        // Reserved ext_op 0x7 (formerly MAP_DENSE) is rejected.
        invalid(words(0xD700_0001, 0xDF80_0000));

        // Tag 6 = NONE decodes to null result.
        assertNull(Envelope.decode(words(0x0000_0006, 0xDB00_0000, 0xCC80_0001)).result);
    }

    @Test public void unknownMalformedFieldsAndKnownExtensionsReject() {
        // Malformed VEC with stride = 0 in unknown tag 100 must reject.
        byte[] badVec = words(
                0x0000_0000, 0x0000_0001, 0x0000_0000, // 0..2: desc (stride=0)
                0x0000_0064, 0xD500_0003,              // 3..4: tag 100 -> VEC(rel=3 -> word 0)
                0xCC80_0001                            // 5: TAGGED root footer
        );
        try { Envelope.decode(badVec); fail(); } catch (IllegalArgumentException expected) { }

        // Unsorted SET {2, 1} in unknown tag 100 must reject when SORTED bit is set.
        byte[] badSet = words(
                0x0000_0002, 0x0000_0001, // 0..1: unsorted SET dir
                0x0000_0064, 0xC400_2002, // 2..3: tag 100 -> SET(rel=2 -> word 0, cnt=2)
                0xCC80_0001               // 4: TAGGED root footer (SORTED)
        );
        try { Envelope.decode(badSet); fail(); } catch (IllegalArgumentException expected) { }

        // EXT_REF in known tag 6 (result) or unknown tag 100 must reject.
        byte[] extRef = words(
                0x0000_0001, 0x0000_0000, 0x0000_0004, // 0..2: EXT_REF desc
                0x0000_0006, 0xD400_0003,              // 3..4: tag 6 -> EXT_REF(rel=3 -> word 0)
                0xCC80_0001
        );
        try { Envelope.decode(extRef); fail(); } catch (IllegalArgumentException expected) { }

        // Depth > 32 in unknown tag 100 must reject.
        int[] deep = new int[38];
        deep[0] = 0;
        for (int i = 1; i <= 34; i++) deep[i] = 0xC000_1001; // 34 nested LISTs
        deep[35] = 0x0000_0064; // tag 100 (dir_word = 35)
        deep[36] = 0xC000_1001; // LIST(rel=1 -> word 34)
        deep[37] = 0xCC80_0001; // TAGGED root footer (cnt=1)
        try { Envelope.decode(words(deep)); fail(); } catch (IllegalArgumentException expected) { }
    }

    @Test public void fval4EnvelopeExtendedTagsAndLargeContainers() {
        Envelope req = new Envelope();
        req.componentName = "net";
        req.methodName = "wifi_scan";
        req.id = 42L;
        req.timeoutMs = 5000L;
        req.cid = 225L;
        req.event = 7L;
        req.from = "android-local";
        req.putField("fresh", true);
        req.putField("channel", 6);
        byte[] encoded = req.encode();
        Envelope dec = Envelope.decode(encoded);
        assertEquals(Long.valueOf(225), dec.componentTag);
        assertEquals(Long.valueOf(225), dec.cid);
        assertEquals("wifi_scan", dec.methodName);
        assertEquals(42L, dec.id);
        assertEquals(Long.valueOf(5000), dec.timeoutMs);
        assertEquals(Long.valueOf(7), dec.event);
        assertEquals("android-local", dec.from);
        assertTrue(dec.getBoolField("fresh", false));
        assertEquals(6, dec.getIntField("channel", 0));

        Envelope ok = Envelope.ok(42L, "accepted");
        Envelope okDec = Envelope.decode(ok.encode());
        assertEquals(42L, okDec.id);
        assertEquals("accepted", okDec.result);

        Envelope err = Envelope.err(42L, "boom");
        Envelope errDec = Envelope.decode(err.encode());
        assertEquals(42L, errDec.id);
        assertTrue(errDec.error instanceof Map);

        // Large list > 128 items (formerly capped at 128) now round-trips cleanly.
        java.util.ArrayList<Integer> big = new java.util.ArrayList<>(200);
        for (int i = 0; i < 200; i++) big.add(i);
        @SuppressWarnings("unchecked")
        List<Object> bigDec = (List<Object>) Fval4Codec.decodeValue(Fval4Codec.encodeValue(big));
        assertEquals(200, bigDec.size());
        assertEquals(199L, bigDec.get(199));

        // Typed int[] / long[] round-trip in Bundle.
        Bundle data = new Bundle();
        data.putIntArray("channels", new int[] {1, 6, 11});
        data.putLongArray("ts", new long[] {1000L, 1L << 40});
        Bundle root = new Bundle();
        root.putBundle("data", data);
        MeshStream stream = Fval4Codec.decode(Fval4Codec.encodeBundle(root));
        assertEquals(MeshStream.ENCODING_FVAL4, stream.encoding);
        assertArrayEquals(new int[] {1, 6, 11}, stream.data.getIntArray("channels"));
        assertArrayEquals(new long[] {1000L, 1L << 40}, stream.data.getLongArray("ts"));
    }
}
