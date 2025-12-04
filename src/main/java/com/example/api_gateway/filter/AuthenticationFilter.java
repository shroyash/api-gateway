package com.example.api_gateway.filter;

import com.example.api_gateway.util.JwtUtil;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.MalformedJwtException;
import io.jsonwebtoken.SignatureException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.ReactiveSecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.stream.Collectors;

@Slf4j
@Component
public class AuthenticationFilter implements WebFilter {

    private final JwtUtil jwtUtil;

    public AuthenticationFilter(JwtUtil jwtUtil) {
        this.jwtUtil = jwtUtil;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        String path = exchange.getRequest().getURI().getPath();

        // Allow /api/auth/** and /actuator/health without authentication
        if (isPublicPath(path)) {
            return chain.filter(exchange);
        }

        // Extract token from Authorization header or cookie
        String token = jwtUtil.extractToken(exchange.getRequest());
        if (token == null) {
            return sendUnauthorized(exchange, "Authentication required - token missing");
        }

        try {
            Claims claims = jwtUtil.validateToken(token);
            String username = claims.getSubject();

            // Extract and normalize roles
            List<String> roles = extractRoles(claims);

            // Convert to Spring Security authorities
            List<SimpleGrantedAuthority> authorities = roles.stream()
                    .map(SimpleGrantedAuthority::new)
                    .collect(Collectors.toUnmodifiableList());

            // Create authentication token
            UsernamePasswordAuthenticationToken auth =
                    new UsernamePasswordAuthenticationToken(username, null, authorities);

            // Store user info in exchange attributes
            exchange.getAttributes().put("user-id", username);
            exchange.getAttributes().put("user-roles", roles);
            exchange.getAttributes().put("user-roles-string", String.join(",", roles));

            log.debug("User authenticated: {} with roles: {}", username, roles);

            // Continue filter chain with security context
            return chain.filter(exchange)
                    .contextWrite(ReactiveSecurityContextHolder.withSecurityContext(
                            Mono.just(new SecurityContextImpl(auth))
                    ));

        } catch (ExpiredJwtException e) {
            log.warn("Token expired for request: {}", exchange.getRequest().getURI());
            return sendUnauthorized(exchange, "Token expired - please login again");
        } catch (SignatureException | MalformedJwtException e) {
            log.warn("Invalid JWT token for request: {}", exchange.getRequest().getURI());
            return sendUnauthorized(exchange, "Invalid JWT token");
        } catch (Exception e) {
            log.error("Unexpected error during authentication", e);
            return sendUnauthorized(exchange, "Authentication failed");
        }
    }

    /**
     * Extract roles from JWT claims, handling both string and collection formats
     */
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

    /**
     * Only allow /api/auth/** and /actuator/health as public
     */
    private boolean isPublicPath(String path) {
        return path.startsWith("/api/auth/") || path.equals("/actuator/health");
    }

    /**
     * Send 401 Unauthorized response with error details
     */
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

    /**
     * Sanitize error message to prevent JSON injection
     */
    private String sanitizeMessage(String message) {
        return message.replaceAll("[\"\\\\]", "");
    }
}
