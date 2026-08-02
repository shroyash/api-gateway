package com.example.api_gateway.consumer;

import com.example.api_gateway.event.UserSuspendedEvent;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.stereotype.Component;

import java.time.LocalDateTime;
import java.time.ZoneOffset;

@Slf4j
@Component
@RequiredArgsConstructor
public class UserSuspendedConsumer {

    private final ReactiveStringRedisTemplate redisTemplate;

    @KafkaListener(
            topics = "user-suspended",
            groupId = "api-gateway-group"
    )
    public void handleUserSuspended(UserSuspendedEvent event) {
        String redisKey = "user:" + event.getUserId() + ":invalidatedAt";

        if (event.isSuspended()) {
            long epochSecond = LocalDateTime.now().toEpochSecond(ZoneOffset.UTC);

            redisTemplate.opsForValue()
                    .set(redisKey, String.valueOf(epochSecond))
                    .doOnSuccess(ok -> log.info(
                            "Redis tokenInvalidatedAt set for userId={}", event.getUserId()))
                    .doOnError(ex -> log.error(
                            "Failed to set Redis for userId={}: {}", event.getUserId(), ex.getMessage()))
                    .subscribe();

        } else {
            // ── UNSUSPEND: remove from Redis ──────────────────────────────
            redisTemplate.delete(redisKey)
                    .doOnSuccess(ok -> log.info(
                            "Redis tokenInvalidatedAt removed for userId={}", event.getUserId()))
                    .subscribe();
        }
    }
}