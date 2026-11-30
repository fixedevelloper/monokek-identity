package com.monokek.identity.security;

import java.time.Instant;
import java.util.Optional;

/** Where {@link GraceRefreshAuthorizationService} remembers refresh tokens that were just rotated. */
public interface RotatedTokenStore {

    record Rotated(String authorizationId, Instant until) {}

    /** Remembers that {@code oldToken} (already replaced) may still resolve to {@code authorizationId} until {@code until}. */
    void remember(String oldToken, String authorizationId, Instant until, Instant now);

    Optional<Rotated> find(String token);

    void forget(String token);

    /** Drops everything remembered for this authorization (logout / revocation). */
    void forgetAuthorization(String authorizationId);
}
