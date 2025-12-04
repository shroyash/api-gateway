package com.example.api_gateway.util;

import java.io.InputStream;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

public class JwtKeyUtil {
    // ✅ This utility loads the RSA public key from file

    /**
     * ✅ Load RSA Public Key from resources/public.pem
     *
     * How it works:
     * 1. Read public.pem file from classpath
     * 2. Remove PEM headers ("-----BEGIN PUBLIC KEY-----", etc)
     * 3. Decode Base64 encoded key
     * 4. Create X509EncodedKeySpec from decoded bytes
     * 5. Generate RSA public key
     */
    public static PublicKey getPublicKey() {
        try {
            // ✅ Load public.pem file from src/main/resources/
            InputStream is = JwtKeyUtil.class.getClassLoader()
                    .getResourceAsStream("public.pem");

            if (is == null) {
                throw new RuntimeException("public.pem file not found in resources");
                // ✅ If file not found, throw error immediately
            }

            // ✅ Read all bytes from file
            String keyContent = new String(is.readAllBytes());

            // ✅ Remove PEM headers and footers
            // Example input:
            // -----BEGIN PUBLIC KEY-----
            // MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA...
            // -----END PUBLIC KEY-----

            String key = keyContent
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    // ✅ Remove start marker

                    .replace("-----END PUBLIC KEY-----", "")
                    // ✅ Remove end marker

                    .replaceAll("\\s+", "");
            // ✅ Remove all whitespace (newlines, spaces, tabs)

            // ✅ Decode Base64 string to bytes
            byte[] decoded = Base64.getDecoder().decode(key);

            // ✅ Create X509EncodedKeySpec from decoded bytes
            // X509 is the standard format for public keys
            X509EncodedKeySpec spec = new X509EncodedKeySpec(decoded);

            // ✅ Get KeyFactory for RSA algorithm
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            // ✅ "RSA" - the algorithm used for these keys

            // ✅ Generate PublicKey from spec
            PublicKey publicKey = keyFactory.generatePublic(spec);

            return publicKey;
            // ✅ Return the loaded public key

        } catch (Exception e) {
            throw new RuntimeException("Failed to load public key from RSA file", e);
            // ✅ If anything fails, throw RuntimeException
        }
    }
}