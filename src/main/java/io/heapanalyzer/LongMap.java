package io.heapanalyzer;

import java.util.function.BiConsumer;

/** Open-addressing map from a non-zero long (an hprof object id) to a value, without boxing the keys. Not thread-safe. */
final class LongMap<V> {
    private long[] keys;
    private Object[] vals;
    private int size, mask;

    LongMap() { this(16); }

    LongMap(int expected) {
        int cap = 16;
        while (cap < expected * 2) cap <<= 1;
        keys = new long[cap];
        vals = new Object[cap];
        mask = cap - 1;
    }

    static int slot(long k, int mask) {
        k ^= k >>> 33; k *= 0xff51afd7ed558ccdL; k ^= k >>> 33;
        return (int) k & mask;
    }

    int size() { return size; }

    boolean containsKey(long k) { return k != 0 && keys[find(k)] == k; }

    @SuppressWarnings("unchecked")
    V get(long k) {
        if (k == 0) return null;
        int i = find(k);
        return keys[i] == k ? (V) vals[i] : null;
    }

    private int find(long k) {
        int i = slot(k, mask);
        while (keys[i] != 0 && keys[i] != k) i = (i + 1) & mask;
        return i;
    }

    /** Stores the value and returns the previous one. */
    @SuppressWarnings("unchecked")
    V put(long k, V v) {
        if (k == 0) throw new IllegalArgumentException("id 0");
        int i = find(k);
        if (keys[i] == k) { V old = (V) vals[i]; vals[i] = v; return old; }
        keys[i] = k; vals[i] = v;
        if (++size * 2 > keys.length) grow();
        return null;
    }

    /** Stores the value only when the key is new; returns the value now kept. */
    @SuppressWarnings("unchecked")
    V putIfAbsent(long k, V v) {
        int i = find(k);
        if (keys[i] == k) return (V) vals[i];
        put(k, v);
        return v;
    }

    private void grow() {
        long[] ok = keys; Object[] ov = vals;
        keys = new long[ok.length * 2]; vals = new Object[ok.length * 2]; mask = keys.length - 1; size = 0;
        for (int i = 0; i < ok.length; i++) if (ok[i] != 0) put(ok[i], (V) ov[i]);
    }

    @SuppressWarnings("unchecked")
    void forEach(BiConsumer<Long, V> f) {
        for (int i = 0; i < keys.length; i++) if (keys[i] != 0) f.accept(keys[i], (V) vals[i]);
    }

    /** Map from a non-zero long to a long, 0 meaning missing; fixed capacity, for one large lookup table. */
    static final class Longs {
        private final long[] keys, vals;
        private final int mask;
        private int size;

        Longs(int expected) {
            int cap = 16;
            while (cap < expected * 3L / 2) cap <<= 1;
            keys = new long[cap]; vals = new long[cap]; mask = cap - 1;
        }

        int size() { return size; }

        void put(long k, long v) {
            int i = slot(k, mask);
            while (keys[i] != 0 && keys[i] != k) i = (i + 1) & mask;
            if (keys[i] == 0) size++;
            keys[i] = k; vals[i] = v;
        }

        long get(long k) {
            int i = slot(k, mask);
            while (keys[i] != 0) { if (keys[i] == k) return vals[i]; i = (i + 1) & mask; }
            return 0;
        }
    }

    /** A set of ids is a map whose values are ignored. */
    static final class Set {
        private long[] keys = new long[16];
        private int size, mask = 15;

        int size() { return size; }
        boolean isEmpty() { return size == 0; }

        boolean contains(long k) {
            if (k == 0 || size == 0) return false;
            int i = slot(k, mask);
            while (true) {
                long x = keys[i];
                if (x == k) return true;
                if (x == 0) return false;
                i = (i + 1) & mask;
            }
        }

        void forEach(java.util.function.LongConsumer f) {
            for (long x : keys) if (x != 0) f.accept(x);
        }

        boolean add(long k) {
            if (k == 0) return false;
            int i = slot(k, mask);
            while (keys[i] != 0) { if (keys[i] == k) return false; i = (i + 1) & mask; }
            keys[i] = k;
            if (++size * 2 > keys.length) {
                long[] ok = keys; keys = new long[ok.length * 2]; mask = keys.length - 1; size = 0;
                for (long x : ok) if (x != 0) add(x);
            }
            return true;
        }
    }
}
