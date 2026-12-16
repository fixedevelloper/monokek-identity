package com.monokek.identity.application;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * Forgets every token issued to a user, so a revoked account cannot refresh a session — and does not get its old
 * sessions back if it is reactivated. An access token already handed out stays valid until it expires (resource servers
 * only check its signature).
 */
@Component
public class SessionRevoker {

    private final JdbcTemplate jdbcTemplate;

    public SessionRevoker(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public void revokeAll(Long userId) {
        jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE principal_name = ?", String.valueOf(userId));
    }
}
