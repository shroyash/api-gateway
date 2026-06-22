package com.example.api_gateway.filter;

import com.example.api_gateway.util.JwtUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.security.SecurityException;
import lombok.extern.slf4j.Slf4j;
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

    public AuthenticationFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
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

        try {
            Claims claims = jwtUtil.validateToken(token);
            String username = claims.getSubject();
            String userId = claims.get("id", String.class);
            if (userId == null) {
                userId = username;
            }

            List<String> roles = extractRoles(claims);

            List<SimpleGrantedAuthority> authorities = roles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toUnmodifiableList());

            UsernamePasswordAuthenticationToken auth =
                    new UsernamePasswordAuthenticationToken(username, null, authorities);

            exchange.getAttributes().put("user-id", userId);
            exchange.getAttributes().put("user-roles", roles);
            exchange.getAttributes().put("user-roles-string", String.join(",", roles));

            final String finalUserId = userId;
            final String finalUsername = username;
            final String finalRoles = String.join(",", roles);

            // Copy existing headers into a new mutable HttpHeaders
            HttpHeaders newHeaders = new HttpHeaders();
            newHeaders.addAll(exchange.getRequest().getHeaders());
            newHeaders.set("X-User-Id", finalUserId);
            newHeaders.set("X-Username", finalUsername);
            newHeaders.set("X-User-Roles", finalRoles);

            // Use ServerHttpRequestDecorator to override getHeaders() —
            // the only reliable way to add headers in Spring WebFlux
            // without hitting ReadOnlyHttpHeaders
            ServerHttpRequestDecorator mutatedRequest = new ServerHttpRequestDecorator(exchange.getRequest()) {
                @Override
                public HttpHeaders getHeaders() {
                    return newHeaders;
                }
            };

            ServerWebExchange mutatedExchange = exchange.mutate()
                    .request(mutatedRequest)
                    .build();

            log.debug("User authenticated: {} with userId: {} roles: {}", username, userId, roles);

            return chain.filter(mutatedExchange)
                    .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                            Mono.just(new SecurityContextImpl(auth))
                    ));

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