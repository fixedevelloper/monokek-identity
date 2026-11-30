package com.monokek.identity.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Wraps the real {@link OAuth2AuthorizationService} to tolerate a LOST refresh response.
 *
 * <p>Refresh tokens are rotated ({@code reuseRefreshTokens(false)}): the old value is gone from the DB
 * the moment the new pair is saved. If the response never reaches the terminal (Wi-Fi drop, wake-up,
 * timeout) the client retries with the old token, gets {@code invalid_grant} and the user is logged out
 * although the session is perfectly alive.
 *
 * <p>Here, when a refresh token is replaced by {@link #save}, its previous value is remembered for
 * {@code grace}. A refresh presented with that value inside the window resolves to the same (already
 * rotated) authorization, so the client simply receives another fresh pair. Outside the window the old
 * token is dead as before, which keeps rotation meaningful.
 *
 * <p>Where the old values are remembered is a {@link RotatedTokenStore}: the database in production
 * ({@link JdbcRotatedTokenStore}), so the window survives a restart or redeploy of this service.
 */
public class GraceRefreshAuthorizationService implements OAuth2AuthorizationService {

    private static final Logger log = LoggerFactory.getLogger(GraceRefreshAuthorizationService.class);

    private final OAuth2AuthorizationService delegate;
    private final Duration grace;
    private final Clock clock;
    private final RotatedTokenStore rotated;

    public GraceRefreshAuthorizationService(OAuth2AuthorizationService delegate, Duration grace) {
        this(delegate, grace, Clock.systemUTC(), new InMemoryRotatedTokenStore());
    }

    public GraceRefreshAuthorizationService(OAuth2AuthorizationService delegate, Duration grace, RotatedTokenStore store) {
        this(delegate, grace, Clock.systemUTC(), store);
    }

    GraceRefreshAuthorizationService(OAuth2AuthorizationService delegate, Duration grace, Clock clock) {
        this(delegate, grace, clock, new InMemoryRotatedTokenStore());
    }

    GraceRefreshAuthorizationService(OAuth2AuthorizationService delegate, Duration grace, Clock clock, RotatedTokenStore store) {
        this.delegate = delegate;
        this.grace = grace;
        this.clock = clock;
        this.rotated = store;
    }

    @Override
    public void save(OAuth2Authorization authorization) {
        if (!grace.isZero() && !grace.isNegative()) {
            String oldValue = refreshValue(readable(authorization.getId()));
            String newValue = refreshValue(authorization);
            if (oldValue != null && newValue != null && !oldValue.equals(newValue)) {
                Instant now = clock.instant();
                rotated.remember(oldValue, authorization.getId(), now.plus(grace), now);
            }
        }
        delegate.save(authorization);
    }

    @Override
    public void remove(OAuth2Authorization authorization) {
        rotated.forgetAuthorization(authorization.getId());
        delegate.remove(authorization);
    }

    @Override
    public OAuth2Authorization findById(String id) {
        return delegate.findById(id);
    }

    @Override
    public OAuth2Authorization findByToken(String token, OAuth2TokenType tokenType) {
        OAuth2Authorization found = delegate.findByToken(token, tokenType);
        if (found != null || tokenType == null || !OAuth2TokenType.REFRESH_TOKEN.equals(tokenType)) {
            return found;
        }
        RotatedTokenStore.Rotated r = rotated.find(token).orElse(null);
        if (r == null) {
            return null;
        }
        if (r.until().isBefore(clock.instant())) {
            rotated.forget(token);
            return null;
        }
        OAuth2Authorization current = readable(r.authorizationId());
        if (current != null) {
            log.info("Refresh token deja tourne re-presente dans la fenetre de grace ({}s): reponse perdue cote client "
                    + "probable, authorization={}", grace.toSeconds(), r.authorizationId());
        }
        return current;
    }

    /**
     * The stored row, or null when it does not exist OR cannot be deserialized (rows written by an older version carry types the
     * allowlist refuses). A grace window is a convenience: it must never be able to fail the refresh it is only meant to rescue.
     */
    private OAuth2Authorization readable(String id) {
        try {
            return delegate.findById(id);
        } catch (RuntimeException e) {
            log.warn("Autorisation {} illisible, pas de fenetre de grace pour elle: {}", id, e.getMessage());
            return null;
        }
    }

    private static String refreshValue(OAuth2Authorization authorization) {
        if (authorization == null || authorization.getRefreshToken() == null) {
            return null;
        }
        return authorization.getRefreshToken().getToken().getTokenValue();
    }
}
