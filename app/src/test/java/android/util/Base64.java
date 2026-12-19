package android.util;

// Unit tests run on a plain JVM, where the Android stub of this class throws
// "Method ... not mocked". The crypto code reaches it through b64() and ub(), so tests of
// whole packets need a working copy. This file exists only in the test source set.
public final class Base64 {
    public static final int DEFAULT = 0;
    public static final int NO_WRAP = 2;

    private Base64() {
    }

    public static String encodeToString(byte[] input, int flags) {
        return java.util.Base64.getEncoder().encodeToString(input);
    }

    public static byte[] decode(String str, int flags) {
        return java.util.Base64.getDecoder().decode(str);
    }
}
