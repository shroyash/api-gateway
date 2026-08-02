package com.example.api_gateway.filter;

import com.example.api_gateway.util.JwtUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SecurityException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpRequestDecorator;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

@Slf4j
public class AuthenticationFilter implements WebFilter {

    private final JwtUtil jwtUtil;
    private final ReactiveStringRedisTemplate redisTemplate;

    public AuthenticationFilter(JwtUtil jwtUtil, ReactiveStringRedisTemplate redisTemplate) {
        this.jwtUtil = jwtUtil;
        this.redisTemplate = redisTemplate;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();

        if (isPublicPath(path)) {
            return chain.filter(exchange);
        }

        String token = jwtUtil.extractToken(exchange.getRequest());
        if (token == null) {
            return sendUnauthorized(exchange, "Authentication required - token missing");
        }

        return processToken(exchange, chain, token);
    }

    private Mono<Void> processToken(ServerWebExchange exchange, WebFilterChain chain, String token) {
        try {
            Claims claims = jwtUtil.validateToken(token);

            String username = claims.getSubject();
            String userId = claims.get("id", String.class);
            if (userId == null) {
                userId = username;
            }

            final String finalUserId = userId;
            final String finalUsername = username;

            // ── tokenInvalidatedAt check via Redis ────────────────────────
            String redisKey = "user:" + finalUserId + ":invalidatedAt";

            return redisTemplate.opsForValue().get(redisKey)
                    .defaultIfEmpty("")
                    .flatMap(invalidatedAtStr -> {

                        if (!invalidatedAtStr.isEmpty()) {
                            long invalidatedAt  = Long.parseLong(invalidatedAtStr);
                            long tokenIssuedAt  = claims.getIssuedAt().getTime() / 1000;

                            if (tokenIssuedAt < invalidatedAt) {
                                log.warn("Suspended user attempted access: userId={}", finalUserId);
                                return sendUnauthorized(exchange, "Account has been suspended");
                            }
                        }

                        return forwardRequest(exchange, chain, claims, finalUserId, finalUsername);
                    })
                    .onErrorResume(ex -> {
                        // Redis down → fail open → let request through
                        log.error("[CRITICAL] Redis check failed — failing open: {}", ex.getMessage());
                        return forwardRequest(exchange, chain, claims, finalUserId, finalUsername);
                    });

        } catch (ExpiredJwtException e) {
            log.warn("Token expired for request: {}", exchange.getRequest().getURI());
            return sendUnauthorized(exchange, "Token expired - please login again");
        } catch (SecurityException | MalformedJwtException e) {
            log.warn("Invalid JWT token for request: {}", exchange.getRequest().getURI());
            return sendUnauthorized(exchange, "Invalid JWT token");
        } catch (Exception e) {
            log.error("Unexpected error during authentication: {} - Type: {}",
                    e.getMessage(), e.getClass().getName(), e);
            return sendUnauthorized(exchange, "Authentication failed");
        }
    }

    private Mono<Void> forwardRequest(
            ServerWebExchange exchange,
            WebFilterChain chain,
            Claims claims,
            String userId,
            String username
    ) {
        List<String> roles = extractRoles(claims);

        List<SimpleGrantedAuthority> authorities = roles.stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toUnmodifiableList());

        UsernamePasswordAuthenticationToken auth =
                new UsernamePasswordAuthenticationToken(username, null, authorities);

        exchange.getAttributes().put("user-id", userId);
        exchange.getAttributes().put("user-roles", roles);
        exchange.getAttributes().put("user-roles-string", String.join(",", roles));

        String finalRoles = String.join(",", roles);

        // copy existing headers
        HttpHeaders newHeaders = new HttpHeaders();
        newHeaders.addAll(exchange.getRequest().getHeaders());

        // strip spoofed headers from client
        newHeaders.remove("X-User-Id");
        newHeaders.remove("X-Username");
        newHeaders.remove("X-User-Roles");

        // set verified values from JWT
        newHeaders.set("X-User-Id",    userId);
        newHeaders.set("X-Username",   username);
        newHeaders.set("X-User-Roles", finalRoles);

        ServerHttpRequestDecorator mutatedRequest = new ServerHttpRequestDecorator(exchange.getRequest()) {
            @Override
            public HttpHeaders getHeaders() {
                return newHeaders;
            }
        };

        ServerWebExchange mutatedExchange = exchange.mutate()
                .request(mutatedRequest)
                .build();

        log.debug("User authenticated: {} userId: {} roles: {}", username, userId, roles);

        return chain.filter(mutatedExchange)
                .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                        Mono.just(new SecurityContextImpl(auth))
                ));
    }

    private List<String> extractRoles(Claims claims) {
        List<String> roles = new ArrayList<>();
        Object rolesClaim = claims.get("roles");

        if (rolesClaim == null) {
            return roles;
        }

        if (rolesClaim instanceof String) {
            roles = Arrays.stream(((String) rolesClaim).split(","))
                    .map(String::trim)
                    .filter(role -> !role.isEmpty())
                    .map(role -> role.startsWith("ROLE_") ? role : "ROLE_" + role)
                    .collect(Collectors.toList());
        } else if (rolesClaim instanceof Collection<?>) {
            @SuppressWarnings("unchecked")
            Collection<Object> roleList = (Collection<Object>) rolesClaim;
            roles = roleList.stream()
                    .map(Object::toString)
                    .map(String::trim)
                    .filter(role -> !role.isEmpty())
                    .map(role -> role.startsWith("ROLE_") ? role : "ROLE_" + role)
                    .collect(Collectors.toList());
        }

        return roles;
    }

    private boolean isPublicPath(String path) {
        return path.startsWith("/api/auth/")
                || path.startsWith("/api/register/")
                || path.equals("/actuator/health")
                || path.startsWith("/ws");
    }

    private Mono<Void> sendUnauthorized(ServerWebExchange exchange, String message) {
        exchange.getResponse().setStatusCode(HttpStatus.UNAUTHORIZED);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        String body = String.format(
                "{\"error\": \"%s\", \"status\": 401, \"timestamp\": %d}",
                sanitizeMessage(message),
                System.currentTimeMillis()
        );

        return exchange.getResponse().writeWith(
                Mono.just(exchange.getResponse()
                        .bufferFactory()
                        .wrap(body.getBytes(StandardCharsets.UTF_8)))
        );
    }

    private String sanitizeMessage(String message) {
        return message.replaceAll("[\"\\\\]", "");
    }
}