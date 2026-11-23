package com.sovworks.eds.usb;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.zip.CRC32;

/**
 * Desktop tests for UsbMassStorage (BOT/SCSI) against a simulated device with fault injection,
 * and for PartitionTable against synthetic GPT/MBR images.
 */
public class UsbSimTest
{
    enum Fault { NONE, CBW_FAIL, DATA_TIMEOUT, BAD_TAG, PHASE_ERROR, UNIT_ATTENTION, ZLP_BEFORE_CSW, DATA_STALL_CSW_OK, SHORT_GOOD,
        OUT_STALL, OUT_TIMEOUT, NO_SYNC_CACHE }

    /** Simulated BOT device backed by an image. Records everything the host sends. */
    static final class SimDevice implements BulkPipe
    {
        final byte[] img; final int bs; final int mps = 1024; final int maxChunk;
        final List<byte[]> sentOut = new ArrayList<>();
        final List<Fault> faults = new ArrayList<>(); // per command, consumed in order
        boolean connected = true, needReset, unitAttentionPending, writeProtected, allowWrites;
        int resets, cmds, writes, syncs;
        long unplugAfterOutBytes = -1; // unplug once this many data-out bytes were taken
        // data-out phase in progress
        int outLeft, outPos; boolean outStalled; Fault outFault = Fault.NONE; int outTag, outStatus;
        // pending response
        byte[] data; int dataPos; byte[] csw; boolean stalled, zlp;
        int senseKey;

        SimDevice(byte[] img, int bs, int maxChunk) { this.img = img; this.bs = bs; this.maxChunk = maxChunk; }

        public int maxPacketSize() { return mps; }

        public int bulkOut(byte[] b, int off, int len, int t)
        {
            if (outLeft > 0 || outStalled)
                return dataOut(b, off, len); // a stalled OUT pipe refuses data until cleared
            sentOut.add(Arrays.copyOfRange(b, off, off + len));
            if (!connected || needReset) return -1;
            Fault f = faults.isEmpty() ? Fault.NONE : faults.remove(0);
            cmds++;
            if (f == Fault.CBW_FAIL) { needReset = true; return -1; }
            if (len != 31) throw new AssertionError("non-CBW bulk OUT of " + len + " bytes");
            ByteBuffer c = ByteBuffer.wrap(b, off, len).order(ByteOrder.LITTLE_ENDIAN);
            if (c.getInt(off) != UsbMassStorage.CBW_SIGNATURE) throw new AssertionError("bad CBW sig");
            int tag = c.getInt(off + 4), dlen = c.getInt(off + 8), flags = b[off + 12] & 0xff;
            byte[] cdb = Arrays.copyOfRange(b, off + 15, off + 15 + b[off + 14]);
            int op = cdb[0] & 0xff;
            boolean wop = op == 0x2A || op == 0x8A;
            if (dlen > 0 && flags != 0x80 && !wop) throw new AssertionError("data-OUT CBW for opcode " + op);
            if (wop && (flags != 0 || dlen <= 0)) throw new AssertionError("WRITE without data-out");
            if (!UsbMassStorage.isAllowed(op) && !(allowWrites && (wop || op == 0x35)))
                throw new AssertionError("disallowed opcode " + op);
            if (wop)
            {
                ByteBuffer cb = ByteBuffer.wrap(cdb);
                long lba = op == 0x2A ? cb.getInt(2) & 0xffffffffL : cb.getLong(2);
                int n = op == 0x2A ? cb.getShort(7) & 0xffff : cb.getInt(10);
                if (n * bs != dlen) throw new AssertionError("WRITE length mismatch");
                writes++;
                outTag = tag; outFault = f; outLeft = dlen; outPos = (int) (lba * bs); outStalled = false; outStatus = 0;
                if (writeProtected) { outStatus = 1; senseKey = 7; }
                if ((lba + n) * bs > img.length) { outStatus = 1; senseKey = 5; }
                data = null; csw = null;
                return 31;
            }
            int status = 0;
            byte[] resp = new byte[0];
            if (f == Fault.UNIT_ATTENTION) unitAttentionPending = true;
            if (unitAttentionPending && op != UsbMassStorage.OP_REQUEST_SENSE && op != UsbMassStorage.OP_INQUIRY)
            {
                unitAttentionPending = false; senseKey = 6; status = 1;
            }
            else switch (op)
            {
                case 0x12: resp = new byte[36]; System.arraycopy("SIMVENDRSimulated Disk  0001".getBytes(), 0, resp, 8, 28); resp[1] = (byte) 0x80; break;
                case 0x00: break;
                case 0x03: resp = new byte[18]; resp[0] = 0x70; resp[2] = (byte) senseKey; resp[12] = 0x28; senseKey = 0; break;
                case 0x25: resp = ByteBuffer.allocate(8).putInt(img.length / bs - 1).putInt(bs).array(); break;
                case 0x1A: resp = new byte[4]; resp[0] = 3; resp[2] = (byte) (writeProtected ? 0x80 : 0); break;
                case 0x35: syncs++; if (f == Fault.NO_SYNC_CACHE) { status = 1; senseKey = 5; } break;
                case 0x28: case 0x88:
                {
                    ByteBuffer cb = ByteBuffer.wrap(cdb);
                    long lba = op == 0x28 ? cb.getInt(2) & 0xffffffffL : cb.getLong(2);
                    int n = op == 0x28 ? cb.getShort(7) & 0xffff : cb.getInt(10);
                    if ((lba + n) * bs > img.length) { status = 1; senseKey = 5; break; }
                    resp = Arrays.copyOfRange(img, (int) (lba * bs), (int) ((lba + n) * bs));
                    break;
                }
                default: throw new AssertionError("unexpected opcode " + op);
            }
            int deliver = Math.min(dlen, resp.length);
            int residue = dlen - deliver;
            if (f == Fault.SHORT_GOOD && deliver > 512) { deliver -= 512; residue = 0; }
            data = Arrays.copyOf(resp, deliver); dataPos = 0;
            stalled = (f == Fault.DATA_STALL_CSW_OK) || (deliver < dlen && deliver % mps == 0);
            if (f == Fault.DATA_STALL_CSW_OK) { data = Arrays.copyOf(resp, deliver / 2 / mps * mps); residue = dlen - data.length; status = 1; senseKey = 3; }
            zlp = f == Fault.ZLP_BEFORE_CSW;
            csw = ByteBuffer.allocate(13).order(ByteOrder.LITTLE_ENDIAN).putInt(UsbMassStorage.CSW_SIGNATURE)
                    .putInt(f == Fault.BAD_TAG ? tag + 7 : tag).putInt(residue)
                    .put((byte) (f == Fault.PHASE_ERROR ? 2 : status)).array();
            if (f == Fault.DATA_TIMEOUT) { data = Arrays.copyOf(resp, Math.min(resp.length, mps)); csw = null; needReset = true; }
            return 31;
        }

        /** Data-out phase of a WRITE: takes data into the image (unless failing), then the CSW is ready. */
        int dataOut(byte[] b, int off, int len)
        {
            if (!connected) return -1;
            if (outStalled) return -1;
            int n = Math.min(len, outLeft);
            if (outFault == Fault.OUT_STALL && outLeft > 2 * mps) { n = 2 * mps; outStalled = true; }
            if (outFault == Fault.OUT_TIMEOUT) { n = Math.min(n, mps); outLeft -= n; outPos += n; needReset = true; outLeft = 0; return n; }
            if (unplugAfterOutBytes >= 0)
            {
                if (unplugAfterOutBytes == 0) { connected = false; return -1; }
                n = (int) Math.min(n, unplugAfterOutBytes); unplugAfterOutBytes -= n;
            }
            if (outStatus == 0) System.arraycopy(b, off, img, outPos, n);
            outPos += n; outLeft -= n;
            if (outStalled)
            {
                // device takes the rest as an error: CSW with residue, MEDIUM ERROR
                int residue = outLeft; outLeft = 0; outStatus = 1; senseKey = 3;
                csw = cswOf(outTag, residue, 1);
                return n;
            }
            if (outLeft == 0)
                csw = cswOf(outTag, 0, outFault == Fault.PHASE_ERROR ? 2 : outStatus);
            if (outLeft == 0 && outFault == Fault.BAD_TAG) csw = cswOf(outTag + 7, 0, 0);
            return n;
        }

        static byte[] cswOf(int tag, int residue, int status)
        {
            return ByteBuffer.allocate(13).order(ByteOrder.LITTLE_ENDIAN).putInt(UsbMassStorage.CSW_SIGNATURE)
                    .putInt(tag).putInt(residue).put((byte) status).array();
        }

        public int bulkIn(byte[] b, int off, int len, int t)
        {
            if (!connected) return -1;
            if (outLeft > 0) return -1; // host must finish the data-out phase first
            if (data != null && dataPos < data.length)
            {
                int n = Math.min(Math.min(len, data.length - dataPos), maxChunk);
                if (n < len && n % mps != 0 && dataPos + n < data.length) n = n / mps * mps;
                System.arraycopy(data, dataPos, b, off, n); dataPos += n;
                return n;
            }
            if (stalled) return -1; // stays halted until cleared
            if (zlp) { zlp = false; return 0; }
            if (csw == null) return -1;
            if (len < 13) return -1; // overflow
            System.arraycopy(csw, 0, b, off, 13);
            csw = null; data = null;
            return 13;
        }

        public boolean clearHalt(boolean in) { if (!connected) return false; if (in) stalled = false; else outStalled = false; return true; }
        public boolean massStorageReset() { if (!connected) return false; resets++; needReset = false; data = null; csw = null; stalled = false; outLeft = 0; outStalled = false; return true; }
        public boolean isConnected() { return connected; }
        public void close() { }
    }

    static int failures = 0;
    static void check(boolean ok, String what) { System.out.println((ok ? "  ok   " : "  FAIL ") + what); if (!ok) failures++; }

    public static void main(String[] a) throws Exception
    {
        Random rnd = new Random(42);
        for (int bs : new int[]{512, 4096})
        {
            System.out.println("== BOT, block size " + bs);
            byte[] img = new byte[bs * 4096];
            rnd.nextBytes(img);
            byte[] orig = img.clone();

            SimDevice sim = new SimDevice(img, bs, 16384);
            sim.faults.add(Fault.NONE); sim.faults.add(Fault.UNIT_ATTENTION); // TUR after power-on
            UsbMassStorage d = UsbMassStorage.open(sim, m -> { });
            check(d.size() == img.length && d.blockSize() == bs, "capacity " + d.size());
            check(d.vendor.equals("SIMVENDR"), "inquiry vendor '" + d.vendor + "'");

            // random reads, all alignments, crossing the 120 KiB command limit
            boolean same = true;
            for (int i = 0; i < 300; i++)
            {
                int len = rnd.nextInt(i % 10 == 0 ? 400_000 : 9000) + 1;
                long off = (long) rnd.nextInt(img.length - len);
                byte[] buf = new byte[len];
                d.readFully(off, buf, 0, len);
                same &= Arrays.equals(buf, Arrays.copyOfRange(img, (int) off, (int) off + len));
            }
            check(same, "300 random unaligned reads match the image");

            for (Fault f : new Fault[]{Fault.CBW_FAIL, Fault.DATA_TIMEOUT, Fault.BAD_TAG, Fault.PHASE_ERROR,
                    Fault.UNIT_ATTENTION, Fault.ZLP_BEFORE_CSW})
            {
                sim.faults.add(f);
                byte[] buf = new byte[3 * bs + 100];
                long off = 5L * bs + 17;
                boolean ok;
                try
                {
                    d.readFully(off, buf, 0, buf.length);
                    ok = Arrays.equals(buf, Arrays.copyOfRange(img, (int) off, (int) off + buf.length));
                }
                catch (IOException e) { ok = false; System.out.println("    " + e); }
                check(ok, "recovers from " + f + " (resets so far " + d.resets + ")");
            }

            sim.faults.add(Fault.DATA_STALL_CSW_OK);
            try { d.readFully(0, new byte[bs * 64], 0, bs * 64); check(false, "medium error is reported"); }
            catch (UsbMassStorage.ScsiException e) { check(e.sense.key == 3, "medium error reported as " + e.sense); }

            sim.faults.add(Fault.SHORT_GOOD);
            try { d.readFully(0, new byte[bs * 8], 0, bs * 8); check(false, "short read with good status detected"); }
            catch (IOException e) { check(true, "short read with good status detected: " + e.getMessage()); }

            // device keeps working after all that
            byte[] buf = new byte[bs * 300];
            d.readFully(bs * 100L, buf, 0, buf.length);
            check(Arrays.equals(buf, Arrays.copyOfRange(img, bs * 100, bs * 400)), "reads fine after faults");

            try { d.readFully(img.length - 10, new byte[20], 0, 20); check(false, "read past end refused"); }
            catch (IOException e) { check(true, "read past end refused"); }

            // every OUT transfer was a 31-byte CBW with an allowed opcode and no data-out
            boolean allCbw = true;
            for (byte[] o : sim.sentOut)
                allCbw &= o.length == 31 && UsbMassStorage.isAllowed(o[15] & 0xff) && ((o[12] & 0xff) == 0x80 || o[12] == 0);
            check(allCbw, sim.sentOut.size() + " OUT transfers, all read-only CBWs");
            check(Arrays.equals(img, orig), "image unchanged");

            // unplug
            sim.connected = false;
            long t0 = System.nanoTime();
            try { d.readFully(0, new byte[bs], 0, bs); check(false, "unplug reported"); }
            catch (IOException e) { check(e.getMessage().contains("disconnected"), "unplug reported: " + e.getMessage()); }
            check((System.nanoTime() - t0) / 1e6 < 1000, "unplug detected quickly");
        }
        writeTests();
        gptTests();
        System.out.println(failures == 0 ? "ALL PASSED" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }

    // ---------------------------------------------------------------- writes

    static void writeTests() throws IOException
    {
        Random rnd = new Random(7);
        for (int bs : new int[]{512, 4096})
        {
            System.out.println("== writes, block size " + bs);
            byte[] img = new byte[bs * 4096];
            rnd.nextBytes(img);
            byte[] model = img.clone();
            SimDevice sim = new SimDevice(img, bs, 16384);
            UsbMassStorage d = UsbMassStorage.open(sim, m -> { });
            long winOff = 64L * bs, winLen = 3000L * bs;

            try { d.writeFully(winOff, new byte[10], 0, 10); check(false, "write refused before enableWrites"); }
            catch (IOException e) { check(!d.isWritable() && sim.writes == 0, "write refused before enableWrites"); }

            sim.writeProtected = true;
            try { d.enableWrites(winOff, winLen); check(false, "write-protected drive refused"); }
            catch (IOException e) { check(e.getMessage().contains("write-protected") && !d.isWritable(), "write-protected drive refused"); }
            sim.writeProtected = false;

            try { d.enableWrites(winOff + 1, winLen); check(false, "unaligned window refused"); }
            catch (IllegalArgumentException e) { check(true, "unaligned window refused"); }

            sim.allowWrites = true;
            d.enableWrites(winOff, winLen);
            check(d.isWritable(), "writes enabled for [" + winOff + ", " + (winOff + winLen) + ")");

            // random writes, all alignments, some crossing the 120 KiB command limit
            for (int i = 0; i < 300; i++)
            {
                int len = rnd.nextInt(i % 10 == 0 ? 300_000 : 9000) + 1;
                long off = winOff + (long) rnd.nextInt((int) winLen - len);
                byte[] buf = new byte[len];
                rnd.nextBytes(buf);
                d.writeFully(off, buf, 0, len);
                System.arraycopy(buf, 0, model, (int) off, len);
            }
            check(Arrays.equals(img, model), "300 random unaligned writes: device = model (" + sim.writes + " WRITEs)");
            byte[] rb = new byte[(int) winLen];
            d.readFully(winOff, rb, 0, rb.length);
            check(Arrays.equals(rb, Arrays.copyOfRange(model, (int) winOff, (int) (winOff + winLen))), "read back matches");

            for (long[] bad : new long[][]{{winOff - 1, 2}, {winOff + winLen - 1, 2}, {0, 512}, {img.length - 512, 512}})
            {
                try { d.writeFully(bad[0], new byte[(int) bad[1]], 0, (int) bad[1]); check(false, "write outside window refused"); }
                catch (SecurityException e) { check(Arrays.equals(img, model), "write at " + bad[0] + "+" + bad[1] + " outside the window refused"); }
            }

            for (Fault f : new Fault[]{Fault.CBW_FAIL, Fault.OUT_TIMEOUT, Fault.BAD_TAG, Fault.PHASE_ERROR, Fault.UNIT_ATTENTION})
            {
                sim.faults.add(f);
                byte[] buf = new byte[3 * bs + 100];
                rnd.nextBytes(buf);
                long off = winOff + 5L * bs + 17;
                boolean ok;
                try
                {
                    d.writeFully(off, buf, 0, buf.length);
                    System.arraycopy(buf, 0, model, (int) off, buf.length);
                    ok = Arrays.equals(img, model);
                }
                catch (IOException e) { ok = false; System.out.println("    " + e); }
                check(ok, "write recovers from " + f + " (resets so far " + d.resets + ")");
            }

            sim.faults.add(Fault.OUT_STALL);
            byte[] big = new byte[bs * 16];
            try { d.writeFully(winOff, big, 0, big.length); check(false, "stalled write reported"); }
            catch (UsbMassStorage.ScsiException e)
            {
                check(e.sense.key == 3, "stalled write reported as " + e.sense);
                System.arraycopy(img, (int) winOff, model, (int) winOff, big.length); // partially written: whatever the device has
            }
            byte[] after = new byte[bs * 4];
            rnd.nextBytes(after);
            d.writeFully(winOff + 100L * bs, after, 0, after.length);
            System.arraycopy(after, 0, model, (int) winOff + 100 * bs, after.length);
            check(Arrays.equals(img, model), "writes fine after a stall");

            int s0 = sim.syncs;
            d.flush();
            check(sim.syncs == s0 + 1, "flush sends SYNCHRONIZE CACHE");
            d.flush();
            check(sim.syncs == s0 + 1, "flush with nothing written sends nothing");
            d.writeFully(winOff, new byte[1], 0, 1); model[(int) winOff] = 0;
            sim.faults.add(Fault.NO_SYNC_CACHE);
            d.flush();
            check(true, "drive without SYNCHRONIZE CACHE: flush succeeds");

            // everything went out as CBWs (data-out only after WRITE CBWs)
            boolean ok = true;
            for (byte[] o : sim.sentOut)
                ok &= o.length == 31 && o[0] == 0x55 && o[1] == 0x53;
            check(ok, sim.sentOut.size() + " CBWs, all well-formed");

            int s1 = sim.syncs;
            d.writeFully(winOff + 9, new byte[]{4}, 0, 1); model[(int) winOff + 9] = 4;
            d.flush();
            check(sim.syncs == s1 && Arrays.equals(img, model), "no SYNCHRONIZE CACHE again once unsupported");
            d.close();

            SimDevice sim3 = new SimDevice(img, bs, 16384);
            sim3.allowWrites = true;
            UsbMassStorage d3 = UsbMassStorage.open(sim3, m -> { });
            d3.enableWrites(winOff, winLen);
            d3.writeFully(winOff + 7, new byte[]{1, 2, 3}, 0, 3); System.arraycopy(new byte[]{1, 2, 3}, 0, model, (int) winOff + 7, 3);
            d3.close();
            check(sim3.syncs == 1 && Arrays.equals(img, model), "close flushes");

            // unplug in the middle of a write: reported, no hang, later writes fail at once
            SimDevice sim2 = new SimDevice(img, bs, 16384);
            sim2.allowWrites = true;
            UsbMassStorage d2 = UsbMassStorage.open(sim2, m -> { });
            d2.enableWrites(winOff, winLen);
            sim2.unplugAfterOutBytes = bs * 3L;
            long t0 = System.nanoTime();
            try { d2.writeFully(winOff, new byte[bs * 64], 0, bs * 64); check(false, "unplug during write reported"); }
            catch (IOException e) { check(e.getMessage().contains("disconnected"), "unplug during write reported: " + e.getMessage()); }
            check((System.nanoTime() - t0) / 1e6 < 2000, "unplug during write detected quickly");
            try { d2.writeFully(winOff, new byte[bs], 0, bs); check(false, "write after unplug refused"); }
            catch (IOException e) { check(!d2.isWritable(), "write after unplug refused at once"); }
            d2.close();
        }
    }

    // ---------------------------------------------------------------- partition tables

    static final class Mem implements com.sovworks.eds.luks2.Luks2Header.Source
    {
        final byte[] b; Mem(byte[] b) { this.b = b; }
        public long size() { return b.length; }
        public void readFully(long off, byte[] buf, int o, int l) throws IOException
        {
            if (off < 0 || off + l > b.length) throw new IOException("oob");
            System.arraycopy(b, (int) off, buf, o, l);
        }
    }

    static byte[] guidBytes(String g)
    {
        String h = g.replace("-", "");
        byte[] r = new byte[16];
        for (int i = 0; i < 16; i++) r[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
        // mixed-endian first three fields
        byte[] o = r.clone();
        r[0] = o[3]; r[1] = o[2]; r[2] = o[1]; r[3] = o[0]; r[4] = o[5]; r[5] = o[4]; r[6] = o[7]; r[7] = o[6];
        return r;
    }

    static int crc(byte[] b, int off, int len) { CRC32 c = new CRC32(); c.update(b, off, len); return (int) c.getValue(); }

    /** Builds a GPT disk with the given partitions {firstLba, lastLba}. */
    static byte[] gptImage(int bs, long blocks, long[][] parts)
    {
        byte[] img = new byte[(int) (bs * blocks)];
        // protective MBR
        img[446 + 4] = (byte) 0xEE; img[510] = 0x55; img[511] = (byte) 0xAA;
        int n = 128, esz = 128;
        byte[] arr = new byte[n * esz];
        for (int i = 0; i < parts.length; i++)
        {
            ByteBuffer e = ByteBuffer.wrap(arr, i * esz, esz).order(ByteOrder.LITTLE_ENDIAN);
            System.arraycopy(guidBytes(PartitionTable.TYPE_LINUX_LUKS), 0, arr, i * esz, 16);
            System.arraycopy(guidBytes("11111111-2222-3333-4444-55555555555" + i), 0, arr, i * esz + 16, 16);
            e.putLong(i * esz + 32, parts[i][0]).putLong(i * esz + 40, parts[i][1]);
            byte[] name = ("part" + i).getBytes(StandardCharsets.UTF_16LE);
            System.arraycopy(name, 0, arr, i * esz + 56, name.length);
        }
        long arrBlocks = (arr.length + bs - 1) / bs;
        long firstUsable = 2 + arrBlocks, lastUsable = blocks - 2 - arrBlocks;
        writeHdr(img, bs, 1, blocks - 1, 2, firstUsable, lastUsable, arr, n, esz);
        writeHdr(img, bs, blocks - 1, 1, blocks - 1 - arrBlocks, firstUsable, lastUsable, arr, n, esz);
        return img;
    }

    static void writeHdr(byte[] img, int bs, long my, long alt, long entries, long fu, long lu, byte[] arr, int n, int esz)
    {
        System.arraycopy(arr, 0, img, (int) (entries * bs), arr.length);
        ByteBuffer h = ByteBuffer.wrap(img, (int) (my * bs), 92).order(ByteOrder.LITTLE_ENDIAN);
        int o = (int) (my * bs);
        System.arraycopy("EFI PART".getBytes(), 0, img, o, 8);
        h.putInt(o + 8, 0x00010000).putInt(o + 12, 92).putInt(o + 16, 0).putLong(o + 24, my).putLong(o + 32, alt)
                .putLong(o + 40, fu).putLong(o + 48, lu).putLong(o + 72, entries).putInt(o + 80, n).putInt(o + 84, esz)
                .putInt(o + 88, crc(arr, 0, arr.length));
        h.putInt(o + 16, crc(img, o, 92));
    }

    static void gptTests() throws IOException
    {
        for (int bs : new int[]{512, 4096})
        {
            System.out.println("== partition tables, block size " + bs);
            long blocks = 2048;
            long[][] parts = {{40, 99}, {100, 1999}};
            byte[] img = gptImage(bs, blocks, parts);
            PartitionTable t = PartitionTable.read(new Mem(img), bs);
            check(t.scheme == PartitionTable.Scheme.GPT && t.partitions.size() == 2 && t.warnings.isEmpty(), "GPT parsed: " + t.partitions);
            PartitionTable.Partition p = t.partitions.get(1);
            check(p.offset == 100L * bs && p.length == 1900L * bs && p.type.equals(PartitionTable.TYPE_LINUX_LUKS)
                    && p.name.equals("part1"), "partition 2 geometry, type and name");
            try { p.readFully(p.length - 4, new byte[8], 0, 8); check(false, "partition bounds enforced"); }
            catch (IOException e) { check(true, "partition bounds enforced"); }

            byte[] c1 = img.clone(); c1[bs + 40] ^= 1; // primary header first_usable bit flip
            t = PartitionTable.read(new Mem(c1), bs);
            check(t.partitions.size() == 2 && !t.warnings.isEmpty() && t.warnings.get(0).contains("backup"),
                    "damaged primary header -> backup used: " + t.warnings);

            byte[] c2 = img.clone(); c2[2 * bs + 33] ^= 1; // primary entry array
            t = PartitionTable.read(new Mem(c2), bs);
            check(t.partitions.size() == 2 && t.warnings.get(0).contains("entry array CRC"), "damaged primary entries -> backup used");

            byte[] c3 = img.clone(); c3[bs + 40] ^= 1; c3[(int) ((blocks - 1) * bs) + 40] ^= 1;
            try { PartitionTable.read(new Mem(c3), bs); check(false, "both copies damaged -> error"); }
            catch (IOException e) { check(e.getMessage().contains("damaged"), "both copies damaged -> error: " + e.getMessage()); }

            byte[] c4 = gptImage(bs, blocks, new long[][]{{40, 99}, {100, 5000}});
            t = PartitionTable.read(new Mem(c4), bs);
            check(t.partitions.size() == 1 && t.warnings.size() == 1, "partition past the end ignored: " + t.warnings);

            // MBR only
            byte[] m = new byte[bs * 256];
            m[510] = 0x55; m[511] = (byte) 0xAA;
            ByteBuffer mb = ByteBuffer.wrap(m).order(ByteOrder.LITTLE_ENDIAN);
            m[446 + 4] = (byte) 0x83; mb.putInt(446 + 8, 8).putInt(446 + 12, 100);
            m[462 + 4] = 0x05; mb.putInt(462 + 8, 120).putInt(462 + 12, 10);
            m[478 + 4] = (byte) 0x83; mb.putInt(478 + 8, 200).putInt(478 + 12, 500);
            t = PartitionTable.read(new Mem(m), bs);
            check(t.scheme == PartitionTable.Scheme.MBR && t.partitions.size() == 1 && t.warnings.size() == 2,
                    "MBR: 1 partition, extended + out-of-range warned: " + t.warnings);

            // no table (LUKS directly on the device)
            byte[] raw = new byte[bs * 64];
            System.arraycopy(new byte[]{'L', 'U', 'K', 'S', (byte) 0xBA, (byte) 0xBE}, 0, raw, 0, 6);
            t = PartitionTable.read(new Mem(raw), bs);
            check(t.scheme == PartitionTable.Scheme.NONE && t.partitions.size() == 1 && t.partitions.get(0).length == raw.length,
                    "no table -> whole device");
        }
    }
}
