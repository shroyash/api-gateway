package com.example.api_gateway.configs;

import com.example.api_gateway.filter.AuthenticationFilter;
import com.example.api_gateway.util.JwtUtil;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.reactive.CorsWebFilter;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    private static final Logger logger = LoggerFactory.getLogger(SecurityConfig.class);

    private final JwtUtil jwtUtil;
    private final CorsWebFilter corsWebFilter;
    private final ReactiveStringRedisTemplate redisTemplate; // ← ADD

    public SecurityConfig(
            JwtUtil jwtUtil,
            CorsWebFilter corsWebFilter,
            ReactiveStringRedisTemplate redisTemplate // ← ADD
    ) {
        this.jwtUtil = jwtUtil;
        this.corsWebFilter = corsWebFilter;
        this.redisTemplate = redisTemplate; // ← ADD
    }

    @Bean
    public AuthenticationFilter authenticationFilter() {
        return new AuthenticationFilter(jwtUtil, redisTemplate); // ← ADD redisTemplate
    }

    @Bean
    public SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
        http
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .cors(ServerHttpSecurity.CorsSpec::disable)
                .authorizeExchange(exchange -> exchange
                        .pathMatchers(HttpMethod.OPTIONS).permitAll()
                        .pathMatchers("/api/auth/**", "/api/register/**", "/ws/**").permitAll()
                        .pathMatchers("/actuator/health").permitAll()
                        .pathMatchers("/actuator/gateway/routes").permitAll()
                        .pathMatchers("/api/dashboard/admin/**").hasRole("ADMIN")
                        .pathMatchers("/api/dashboard/doctor/**").hasAnyRole("DOCTOR", "ADMIN")
                        .pathMatchers("/api/dashboard/patient/**").hasAnyRole("PATIENT", "ADMIN")
                        .pathMatchers("/api/schedules/**").hasRole("DOCTOR")
                        .anyExchange().authenticated()
                )
                .addFilterBefore(authenticationFilter(), SecurityWebFiltersOrder.AUTHENTICATION)
                .httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable)
                .logout(ServerHttpSecurity.LogoutSpec::disable);

        return http.build();
    }
}