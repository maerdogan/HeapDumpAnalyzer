package io.heapanalyzer;

import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

/** Big-endian reader over a part of the hprof file, with its own buffer, so several threads can read different parts at once. */
final class In {
    private final FileChannel ch;
    private final ByteBuffer buf;
    private final int idSize;
    private long bufStart = -1; // file position of buf[0]
    private int bufLen;
    long pos;

    In(FileChannel ch, int idSize, int bufSize) {
        this.ch = ch;
        this.idSize = idSize;
        this.buf = ByteBuffer.allocate(bufSize);
    }

    void seek(long p) { pos = p; }

    private int at(int n) throws IOException {
        long off = pos - bufStart;
        if (bufStart < 0 || off < 0 || off + n > bufLen) {
            buf.clear();
            int got = 0;
            while (buf.hasRemaining()) {
                int r = ch.read(buf, pos + got);
                if (r < 0) break;
                got += r;
            }
            bufStart = pos; bufLen = got; off = 0;
            if (n > got) throw new EOFException("hprof ends inside a record at " + pos);
        }
        pos += n;
        return (int) off;
    }

    int u1() throws IOException { return buf.get(at(1)) & 0xff; }
    int u2() throws IOException { return buf.getShort(at(2)) & 0xffff; }
    int u4() throws IOException { return buf.getInt(at(4)); }
    long u4L() throws IOException { return buf.getInt(at(4)) & 0xffffffffL; }
    long u8() throws IOException { return buf.getLong(at(8)); }
    long id() throws IOException { return idSize == 8 ? u8() : u4L(); }

    void skip(long n) { pos += n; }

    void read(byte[] dst, int off, int len) throws IOException {
        int chunk = buf.capacity() / 2;
        while (len > 0) {
            int n = Math.min(len, chunk);
            int o = at(n);
            buf.get(o, dst, off, n);
            off += n; len -= n;
        }
    }

    /** Value of a field or array element of the given basic type, as a long; ids for objects. */
    long value(int type) throws IOException {
        return switch (type) {
            case Hprof.OBJECT -> id();
            case Hprof.BOOLEAN, Hprof.BYTE -> u1();
            case Hprof.CHAR, Hprof.SHORT -> u2();
            case Hprof.FLOAT, Hprof.INT -> u4();
            case Hprof.DOUBLE, Hprof.LONG -> u8();
            default -> throw new IOException("unknown basic type " + type + " at " + pos);
        };
    }
}
