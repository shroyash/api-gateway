package com.example.api_gateway.util;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;

import java.security.PublicKey;
import java.util.List;

@Component
public class JwtUtil {

    private static final Logger logger = LoggerFactory.getLogger(JwtUtil.class);
    private final PublicKey publicKey;

    public JwtUtil() {
        this.publicKey = JwtKeyUtil.getPublicKey();
    }

    public Claims validateToken(String token) {
        return Jwts.parserBuilder()
                .setSigningKey(publicKey)
                .build()
                .parseClaimsJws(token)
                .getBody();
    }
    // Extract JWT from header OR cookie
    public String extractToken(ServerHttpRequest request) {
        // 1. Check Authorization header
        String header = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7);
        }

        // 2. Check cookies
        if (request.getCookies().containsKey("jwt")) {
            return request.getCookies().getFirst("jwt").getValue();
        }

        return null;
    }

}
