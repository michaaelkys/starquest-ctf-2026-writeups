package com.ajccbc.drm.core;

import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/* loaded from: /tmp/stage2.dex */
public class LicenseManager {
    private static final byte[] CIPHERTEXT = {-18, -17, -96, -50, -69, -102, -19, -96, -45, -65, -22, 85, 43, 41, -66, 28, -105, 10, -53, -2, -51, -9, -4, -127, -4, 60, -90, 90, 55, 60, 102, -7, -60, -2, 57, -120, 124, 79, 82, -95, -13, 119, 86, 95, 10, 4, 110, 43, -76, -31, -75, -63, -76, -90, -84, 96, 73, 42, 18, -103, 125, -96, -120, -103};

    public static String activate(String str) {
        if (!checkToken(str)) {
            return "ERROR: Invalid License Key";
        }
        try {
            SecretKeySpec secretKeySpec = new SecretKeySpec(MessageDigest.getInstance("SHA-256").digest(str.getBytes("UTF-8")), 0, 16, "AES");
            Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
            cipher.init(2, secretKeySpec);
            return new String(cipher.doFinal(CIPHERTEXT), "UTF-8");
        } catch (Exception unused) {
            return "ERROR: License Decryption Failed";
        }
    }

    public static boolean checkToken(String str) {
        if (str == null) {
            return false;
        }
        String[] split = str.split("-");
        if (split.length != 5 || !split[0].equals("SEC")) {
            return false;
        }
        try {
            int parseInt = Integer.parseInt(split[1], 16);
            int parseInt2 = Integer.parseInt(split[2], 16);
            return (51966 ^ parseInt) == 37712 && 4919 + parseInt2 == 34380 && (Integer.parseInt(split[3], 16) ^ parseInt) == 57217 && ((Integer.parseInt(split[4], 16) + parseInt2) ^ 21930) == 36909;
        } catch (Exception unused) {
            return false;
        }
    }
}
