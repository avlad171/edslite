package com.sovworks.eds.luks2;

import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;

/**
 * Luks2Volume.write against a LUKS2 image made by cryptsetup.
 *
 *   Luks2WriteTest <image> <passphrase> <seed> <expected-sha256-out>
 *
 * Writes into the image (pass a copy), keeps a plaintext model, and checks: read-back = model,
 * no byte outside the data segment changed, out-of-bounds writes refused, write refusals for a
 * read-only device and a damaged primary header. Prints the model's SHA-256 to the out file, so
 * Linux (cryptsetup open + sha256sum) can confirm the ciphertext.
 */
public class Luks2WriteTest
{
    /** File-backed device that records the byte ranges written. */
    static final class FileDev implements Luks2Header.WritableSource, AutoCloseable
    {
        final RandomAccessFile f; final boolean writable;
        final List<long[]> written = new ArrayList<>();
        int flushes;
        FileDev(String path, boolean writable) throws IOException { f = new RandomAccessFile(path, writable ? "rw" : "r"); this.writable = writable; }
        public long size() throws IOException { return f.length(); }
        public synchronized void readFully(long off, byte[] b, int o, int l) throws IOException
        {
            if (off < 0 || off + l > f.length()) throw new IOException("oob read");
            f.seek(off); f.readFully(b, o, l);
        }
        public boolean isWritable() { return writable; }
        public synchronized void writeFully(long off, byte[] b, int o, int l) throws IOException
        {
            if (!writable) throw new IOException("read-only");
            if (off < 0 || off + l > f.length()) throw new IOException("oob write");
            written.add(new long[]{off, l});
            f.seek(off); f.write(b, o, l);
        }
        public void flush() throws IOException { flushes++; f.getFD().sync(); }
        public void close() throws IOException { f.close(); }
    }

    static int failures;
    static void check(boolean ok, String what) { System.out.println((ok ? "  ok   " : "  FAIL ") + what); if (!ok) failures++; }

    public static void main(String[] a) throws Exception
    {
        String img = a[0];
        byte[] pw = a[1].getBytes(StandardCharsets.UTF_8);
        Random rnd = new Random(Long.parseLong(a[2]));
        byte[] orig = Files.readAllBytes(Paths.get(img));

        // read-only device: enableWrites must refuse
        try (FileDev ro = new FileDev(img, false))
        {
            Luks2Header h = Luks2Header.read(ro);
            try (Luks2Volume v = Luks2Volume.unlock(ro, h, pw, null))
            {
                try { v.enableWrites(); check(false, "read-only device: enableWrites refused"); }
                catch (IOException e) { check(!v.isWritable(), "read-only device: enableWrites refused (" + e.getMessage() + ")"); }
                try { v.write(0, new byte[1], 0, 1); check(false, "write without enableWrites refused"); }
                catch (IOException e) { check(true, "write without enableWrites refused"); }
            }
        }

        FileDev dev = new FileDev(img, true);
        Luks2Header h = Luks2Header.read(dev);
        Luks2Header.Segment seg = h.segments.get(0);
        Luks2Volume v = Luks2Volume.unlock(dev, h, pw, null);
        check(v.writeRefusal() == null, "header allows writes (segment at " + seg.offset + ", sector " + seg.sectorSize + ")");
        v.enableWrites();
        check(v.isWritable(), "writes enabled");
        long size = v.size();
        byte[] model = new byte[(int) size];
        v.read(0, model, 0, model.length);

        int n = 400;
        for (int i = 0; i < n; i++)
        {
            int len;
            switch (i % 8)
            {
                case 0: len = 1; break;
                case 1: len = seg.sectorSize; break;
                case 2: len = rnd.nextInt(3 * 1024 * 1024) + 1; break; // crosses the 1 MiB chunks
                default: len = rnd.nextInt(20000) + 1;
            }
            long off = i % 8 == 1 ? (long) rnd.nextInt((int) (size / seg.sectorSize)) * seg.sectorSize
                                  : (long) rnd.nextInt((int) (size - len));
            if (off + len > size) off = size - len;
            byte[] b = new byte[len + 7];
            rnd.nextBytes(b);
            v.write(off, b, 7, len);
            System.arraycopy(b, 7, model, (int) off, len);
        }
        // the very first and last bytes of the segment
        v.write(0, new byte[]{1, 2, 3}, 0, 3); System.arraycopy(new byte[]{1, 2, 3}, 0, model, 0, 3);
        v.write(size - 3, new byte[]{4, 5, 6}, 0, 3); System.arraycopy(new byte[]{4, 5, 6}, 0, model, (int) size - 3, 3);

        for (long[] bad : new long[][]{{size - 1, 2}, {-1, 1}, {size, 1}, {Long.MAX_VALUE - 2, 4}})
        {
            int before = dev.written.size();
            try { v.write(bad[0], new byte[(int) bad[1]], 0, (int) bad[1]); check(false, "write " + bad[0] + "+" + bad[1] + " refused"); }
            catch (IOException e) { check(dev.written.size() == before, "write at " + bad[0] + "+" + bad[1] + " refused, nothing written"); }
        }

        byte[] back = new byte[(int) size];
        v.read(0, back, 0, back.length);
        check(Arrays.equals(back, model), n + " random writes (1 B .. 3 MiB, unaligned): read back = model");

        boolean inside = true;
        for (long[] w : dev.written)
            inside &= w[0] >= seg.offset && w[0] + w[1] <= seg.offset + size && (w[0] - seg.offset) % seg.sectorSize == 0
                      && w[1] % seg.sectorSize == 0;
        check(inside, dev.written.size() + " device writes, all whole sectors inside the data segment");
        v.flush();
        check(dev.flushes == 1, "flush reaches the device");
        v.close();
        dev.close();

        byte[] now = Files.readAllBytes(Paths.get(img));
        check(Arrays.equals(Arrays.copyOfRange(now, 0, (int) seg.offset), Arrays.copyOfRange(orig, 0, (int) seg.offset))
              && Arrays.equals(Arrays.copyOfRange(now, (int) (seg.offset + size), now.length),
                               Arrays.copyOfRange(orig, (int) (seg.offset + size), orig.length)),
              "header, keyslots and everything after the segment unchanged");

        // the written image still unlocks; a damaged primary header refuses writes
        String bad = img + ".badhdr";
        byte[] c = now.clone();
        c[0x1C0] ^= 1; // inside the primary binary header's checksum
        Files.write(Paths.get(bad), c);
        try (FileDev d2 = new FileDev(bad, true))
        {
            Luks2Header h2 = Luks2Header.read(d2);
            try (Luks2Volume v2 = Luks2Volume.unlock(d2, h2, pw, null))
            {
                check(h2.usedSecondary, "damaged primary header: secondary used");
                try { v2.enableWrites(); check(false, "damaged primary header: writes refused"); }
                catch (Luks2Exception e) { check(true, "damaged primary header: writes refused (" + e.getMessage() + ")"); }
            }
        }
        Files.delete(Paths.get(bad));

        MessageDigest md = MessageDigest.getInstance("SHA-256");
        StringBuilder hex = new StringBuilder();
        for (byte x : md.digest(model)) hex.append(String.format("%02x", x));
        Files.write(Paths.get(a[3]), (hex + "\n").getBytes());
        System.out.println(failures == 0 ? "ALL PASSED" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
