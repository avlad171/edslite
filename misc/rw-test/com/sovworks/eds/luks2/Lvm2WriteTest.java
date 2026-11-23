package com.sovworks.eds.luks2;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Random;

/**
 * Writes through LUKS2 -> LVM2 linear LVs on an image made by cryptsetup + lvm2.
 *
 *   Lvm2WriteTest <image> <passphrase> <seed> <out>
 *
 * Checks read-back per LV and that the PV outside the LVs' extents (LVM metadata, free extents)
 * is unchanged; writes "<lv> <sha256>" lines to out for the Linux check.
 */
public class Lvm2WriteTest
{
    static int failures;
    static void check(boolean ok, String what) { System.out.println((ok ? "  ok   " : "  FAIL ") + what); if (!ok) failures++; }

    public static void main(String[] a) throws Exception
    {
        byte[] pw = a[1].getBytes(StandardCharsets.UTF_8);
        Random rnd = new Random(Long.parseLong(a[2]));
        StringBuilder out = new StringBuilder();
        try (Luks2WriteTest.FileDev dev = new Luks2WriteTest.FileDev(a[0], true))
        {
            Luks2Volume v = Luks2Volume.unlock(dev, Luks2Header.read(dev), pw, null);
            v.enableWrites();
            byte[] pvBefore = new byte[(int) v.size()];
            v.read(0, pvBefore, 0, pvBefore.length);
            Lvm2 lvm = Lvm2.read(v);
            check(lvm.volumes.size() == 2, "LVs: " + lvm.volumes.keySet());
            boolean[] inLv = new boolean[pvBefore.length];
            for (Lvm2.LogicalVolume lv : lvm.volumes.values())
            {
                check(lv.isWritable(), lv.name + " writable");
                for (long[] s : lv.segs)
                    Arrays.fill(inLv, (int) s[2], (int) (s[2] + s[1]), true);
                byte[] model = new byte[(int) lv.size];
                lv.readFully(0, model, 0, model.length);
                for (int i = 0; i < 150; i++)
                {
                    int len = rnd.nextInt(i % 5 == 0 ? 2_000_000 : 20000) + 1;
                    long off = (long) rnd.nextInt((int) (lv.size - len));
                    byte[] b = new byte[len];
                    rnd.nextBytes(b);
                    lv.writeFully(off, b, 0, len);
                    System.arraycopy(b, 0, model, (int) off, len);
                }
                try { lv.writeFully(lv.size - 1, new byte[2], 0, 2); check(false, lv.name + ": write past the end refused"); }
                catch (java.io.IOException e) { check(true, lv.name + ": write past the end refused"); }
                byte[] back = new byte[(int) lv.size];
                lv.readFully(0, back, 0, back.length);
                check(Arrays.equals(back, model), lv.name + ": 150 random writes, read back = model");
                StringBuilder hex = new StringBuilder();
                for (byte x : MessageDigest.getInstance("SHA-256").digest(model)) hex.append(String.format("%02x", x));
                out.append(lv.name).append(' ').append(hex).append('\n');
            }
            byte[] pvAfter = new byte[pvBefore.length];
            v.read(0, pvAfter, 0, pvAfter.length);
            boolean same = true;
            for (int i = 0; i < pvAfter.length && same; i++)
                same = inLv[i] || pvAfter[i] == pvBefore[i];
            check(same, "PV outside the LVs (LVM metadata, free extents) unchanged");
            v.flush();
            v.close();
        }
        Files.write(Paths.get(a[3]), out.toString().getBytes());
        System.out.println(failures == 0 ? "ALL PASSED" : failures + " FAILED");
        System.exit(failures == 0 ? 0 : 1);
    }
}
