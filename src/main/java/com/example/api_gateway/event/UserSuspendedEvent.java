package com.example.api_gateway.event;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;


@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class UserSuspendedEvent {

    private UUID userId;
    private String username;
    private String email;

    /** DOCTOR | PATIENT | ADMIN — lets healthcare service route correctly */
    private String role;

    private String reason;
    private LocalDateTime suspendedAt;

    /** True = suspended, False = unsuspended (reuse same topic for both) */
    private boolean suspended;
}
