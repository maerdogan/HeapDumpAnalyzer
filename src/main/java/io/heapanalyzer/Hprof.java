package io.heapanalyzer;

/** Record tags, basic types and the small model types of the hprof format (JAVA PROFILE 1.0.2, as written by HotSpot). */
final class Hprof {
    private Hprof() {}

    // top-level records
    static final int UTF8 = 0x01, LOAD_CLASS = 0x02, FRAME = 0x04, TRACE = 0x05, HEAP_DUMP = 0x0C, HEAP_DUMP_SEGMENT = 0x1C;

    // heap dump sub-records
    static final int ROOT_UNKNOWN = 0xFF, ROOT_JNI_GLOBAL = 0x01, ROOT_JNI_LOCAL = 0x02, ROOT_JAVA_FRAME = 0x03, ROOT_NATIVE_STACK = 0x04,
            ROOT_STICKY_CLASS = 0x05, ROOT_THREAD_BLOCK = 0x06, ROOT_MONITOR_USED = 0x07, ROOT_THREAD_OBJ = 0x08,
            CLASS_DUMP = 0x20, INSTANCE_DUMP = 0x21, OBJ_ARRAY_DUMP = 0x22, PRIM_ARRAY_DUMP = 0x23;

    // basic types
    static final int OBJECT = 2, BOOLEAN = 4, CHAR = 5, FLOAT = 6, DOUBLE = 7, BYTE = 8, SHORT = 9, INT = 10, LONG = 11;

    static int size(int type, int idSize) {
        return switch (type) {
            case OBJECT -> idSize;
            case BOOLEAN, BYTE -> 1;
            case CHAR, SHORT -> 2;
            case FLOAT, INT -> 4;
            case DOUBLE, LONG -> 8;
            default -> throw new IllegalArgumentException("unknown basic type " + type);
        };
    }

    static String primName(int type) {
        return switch (type) {
            case BOOLEAN -> "boolean[]"; case CHAR -> "char[]"; case FLOAT -> "float[]"; case DOUBLE -> "double[]";
            case BYTE -> "byte[]"; case SHORT -> "short[]"; case INT -> "int[]"; case LONG -> "long[]";
            default -> "?[]";
        };
    }

    /** java/util/HashMap -> java.util.HashMap, [Ljava/lang/Object; -> java.lang.Object[], [[I -> int[][]. */
    static String javaName(String n) {
        int dims = 0;
        while (dims < n.length() && n.charAt(dims) == '[') dims++;
        String base = n.substring(dims);
        if (dims > 0) {
            if (base.startsWith("L") && base.endsWith(";")) base = base.substring(1, base.length() - 1);
            else base = switch (base) {
                case "Z" -> "boolean"; case "C" -> "char"; case "F" -> "float"; case "D" -> "double";
                case "B" -> "byte"; case "S" -> "short"; case "I" -> "int"; case "J" -> "long"; default -> base;
            };
        }
        return base.replace('/', '.') + "[]".repeat(dims);
    }

    /** Shallow size the object takes on a 64-bit JVM, approximated from the hprof data: a two-word header, aligned to 8 bytes. */
    static long instanceSize(int idSize, long fieldBytes) { return align(2L * idSize + fieldBytes); }

    static long arraySize(int idSize, long length, int elemSize) { return align(2L * idSize + 4 + length * elemSize); }

    static long align(long n) { return (n + 7) & ~7L; }

    /** A class from its CLASS_DUMP record, with the layout of its instances once linked to its superclasses. */
    static final class ClassInfo {
        long id, superId;
        long[] fieldNames; // own instance fields, utf8 ids
        byte[] fieldTypes;
        // linked layout of an instance: own fields first, then the superclass's, as HotSpot writes them
        int[] offsets; byte[] types; String[] names; String[] declaring;
        int[] refIdx; // indexes into offsets of the object fields

        /** Index of the field with this name, declared by the given class (or any when null); -1 when missing. */
        int field(String name, String declaringClass) {
            if (names == null) return -1;
            for (int i = 0; i < names.length; i++)
                if (names[i].equals(name) && (declaringClass == null || declaringClass.equals(declaring[i]))) return i;
            return -1;
        }
    }

    /** A GC root: its kind and, for thread roots, the thread serial and stack frame. */
    record Root(int type, int thread, int frame) {
        boolean ofThread() {
            return type == ROOT_JAVA_FRAME || type == ROOT_JNI_LOCAL || type == ROOT_NATIVE_STACK || type == ROOT_THREAD_BLOCK || type == ROOT_THREAD_OBJ;
        }
    }

    record Frame(long method, long signature, long source, int classSerial, int line) {}

    record Trace(int thread, long[] frames) {}

    record StaticRef(long classId, long nameId) {}

    /** The parent found for an object: which object refers to it, through which field or array index. */
    record Parent(long id, long classId, String field, long index) {}

    static final int INSTANCE = 1, OBJ_ARRAY = 2, PRIM_ARRAY = 3;

    /** An object read in full during a pass. Arrays keep at most a sample of their elements. */
    static final class Obj {
        long id, classId; // classId: class object id, or -type for primitive arrays
        int kind, primType;
        long size, length;
        byte[] raw;        // instance field bytes, or the first bytes of a primitive array
        long[] elems;      // object array: every element when small, else an evenly spaced sample of the non-null ones
        long nonNull;      // object array: non-null elements
        boolean allElems;
    }
}
