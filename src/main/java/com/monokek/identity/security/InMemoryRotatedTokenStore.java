package com.monokek.identity.security;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** Per-instance, lost on restart. Fine for tests; production uses {@link JdbcRotatedTokenStore}. */
public class InMemoryRotatedTokenStore implements RotatedTokenStore {

    private final Map<String, Rotated> rotated = new ConcurrentHashMap<>();

    @Override
    public void remember(String oldToken, String authorizationId, Instant until, Instant now) {
        rotated.values().removeIf(r -> r.until().isBefore(now));
        rotated.put(oldToken, new Rotated(authorizationId, until));
    }

    @Override
    public Optional<Rotated> find(String token) {
        return Optional.ofNullable(rotated.get(token));
    }

    @Override
    public void forget(String token) {
        rotated.remove(token);
    }

    @Override
    public void forgetAuthorization(String authorizationId) {
        rotated.values().removeIf(r -> r.authorizationId().equals(authorizationId));
    }
}
