package com.monokek.identity.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.UUID;

/**
 * Registers this deployment's OAuth2 clients on first boot (idempotent — checks
 * client_id before inserting). There's no admin UI for this yet: client ids/secrets
 * come from env vars, same operational model as the old shared JWT_SECRET, except
 * now each caller has its own credential and its own scope instead of one
 * god-secret shared by every service.
 */
@Component
public class ClientSeeder implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(ClientSeeder.class);

    private final RegisteredClientRepository registeredClientRepository;
    private final PasswordEncoder passwordEncoder;
    private final String posClientId;
    private final String posClientSecret;
    private final String springServiceClientId;
    private final String springServiceClientSecret;
    private final String internalClientId;
    private final String internalClientSecret;
    private final Duration posAccessTokenTtl;
    private final Duration posRefreshTokenTtl;

    public ClientSeeder(
            RegisteredClientRepository registeredClientRepository,
            PasswordEncoder passwordEncoder,
            @Value("${app.identity.clients.pos.client-id}") String posClientId,
            @Value("${app.identity.clients.pos.client-secret}") String posClientSecret,
            @Value("${app.identity.clients.monokek-spring.client-id}") String springServiceClientId,
            @Value("${app.identity.clients.monokek-spring.client-secret}") String springServiceClientSecret,
            @Value("${app.identity.clients.internal.client-id}") String internalClientId,
            @Value("${app.identity.clients.internal.client-secret}") String internalClientSecret,
            @Value("${app.identity.clients.pos.access-token-minutes:1440}") long posAccessTokenMinutes,
            @Value("${app.identity.clients.pos.refresh-token-days:90}") long posRefreshTokenDays) {
        this.posAccessTokenTtl = Duration.ofMinutes(posAccessTokenMinutes);
        this.posRefreshTokenTtl = Duration.ofDays(posRefreshTokenDays);
        this.registeredClientRepository = registeredClientRepository;
        this.passwordEncoder = passwordEncoder;
        this.posClientId = posClientId;
        this.posClientSecret = posClientSecret;
        this.springServiceClientId = springServiceClientId;
        this.springServiceClientSecret = springServiceClientSecret;
        this.internalClientId = internalClientId;
        this.internalClientSecret = internalClientSecret;
    }

    @Override
    public void run(ApplicationArguments args) {
        seedIfMissing(posClientId, this::posClient);
        seedIfMissing(springServiceClientId, () -> serviceClient(springServiceClientId, springServiceClientSecret, "internal.users.read"));
        seedIfMissing(internalClientId, () -> serviceClient(internalClientId, internalClientSecret, "internal.activity-log.write"));
        syncSecret(posClientId, posClientSecret);
        syncSecret(springServiceClientId, springServiceClientSecret);
        syncSecret(internalClientId, internalClientSecret);
        syncPosTokenSettings();
    }

    /**
     * The same blind spot as the token lifetimes, but worse: a client seeded while the secret was still the
     * placeholder keeps that hash forever, so the secret later configured in .env (and baked into the apps)
     * is refused with {@code invalid_client} on every refresh_token grant — login keeps working (it does not
     * use the secret), the session then dies at the first access-token expiry. Re-hash when the configured
     * secret no longer matches the stored one; nothing else on the client changes.
     */
    private void syncSecret(String clientId, String secret) {
        RegisteredClient existing = registeredClientRepository.findByClientId(clientId);
        if (existing == null || secret == null || secret.isBlank()) {
            return;
        }
        if (secret.startsWith("change-me")) {
            log.warn("Client OAuth2 '{}': le secret configure est encore la valeur par defaut, a remplacer en production.", clientId);
        }
        if (existing.getClientSecret() != null && passwordEncoder.matches(secret, existing.getClientSecret())) {
            return;
        }
        registeredClientRepository.save(RegisteredClient.from(existing)
                .clientSecret(passwordEncoder.encode(secret))
                .build());
        log.warn("Client OAuth2 '{}': le secret en base ne correspondait pas a la configuration, il a ete mis a jour.", clientId);
    }

    /**
     * seedIfMissing never touches an existing row, so a TTL change in config would silently never reach a
     * deployment that already registered the POS client. Re-apply the configured token lifetimes at boot
     * (only those; id, secret and grants are left alone). Sessions are sliding: every refresh issues a new
     * refresh token with a full TTL, so a terminal used at least once per TTL never has to log in again.
     */
    private void syncPosTokenSettings() {
        RegisteredClient existing = registeredClientRepository.findByClientId(posClientId);
        if (existing == null) {
            return;
        }
        TokenSettings current = existing.getTokenSettings();
        if (posAccessTokenTtl.equals(current.getAccessTokenTimeToLive())
                && posRefreshTokenTtl.equals(current.getRefreshTokenTimeToLive())) {
            return;
        }
        registeredClientRepository.save(RegisteredClient.from(existing)
                .tokenSettings(TokenSettings.withSettings(current.getSettings())
                        .accessTokenTimeToLive(posAccessTokenTtl)
                        .refreshTokenTimeToLive(posRefreshTokenTtl)
                        .build())
                .build());
        log.info("Client OAuth2 '{}': durees de session mises a jour (access {}, refresh {}).",
                posClientId, posAccessTokenTtl, posRefreshTokenTtl);
    }

    private void seedIfMissing(String clientId, java.util.function.Supplier<RegisteredClient> factory) {
        if (registeredClientRepository.findByClientId(clientId) != null) {
            return;
        }
        try {
            registeredClientRepository.save(factory.get());
        } catch (DataIntegrityViolationException e) {
            // Check-then-insert isn't atomic — a second instance starting at the same moment
            // (e.g. a rolling deploy) can lose this race against oauth2_registered_client's
            // client_id UNIQUE constraint. Losing it means the other instance already seeded
            // the exact same client, which is the outcome we wanted anyway.
            log.info("Client OAuth2 '{}' déjà enregistré par une autre instance au démarrage.", clientId);
        }
    }

    /**
     * POS terminals / kitchen displays: our custom password grant + refresh_token. Uses
     * CLIENT_SECRET_BASIC rather than a truly public (secret-less) client — Spring
     * Authorization Server's built-in secret-less client authentication
     * (PublicClientAuthenticationConverter) only activates for PKCE authorization_code
     * requests, not extension grants like ours. The secret here identifies "this is a
     * genuine monokek-pos build" (baked into the Tauri app), not an end-user credential —
     * the real authentication factor is still the user's own email+password, checked in
     * PasswordGrantAuthenticationProvider.
     */
    private RegisteredClient posClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(posClientId)
                .clientSecret(passwordEncoder.encode(posClientSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(PasswordGrantAuthenticationToken.GRANT_TYPE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).requireProofKey(false).build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(posAccessTokenTtl)
                        .refreshTokenTimeToLive(posRefreshTokenTtl)
                        .reuseRefreshTokens(false)
                        .build())
                .build();
    }

    /** Server-to-server: client_credentials, one scope per caller/purpose (least privilege). */
    private RegisteredClient serviceClient(String clientId, String clientSecret, String scope) {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(clientId)
                .clientSecret(passwordEncoder.encode(clientSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope(scope)
                .clientSettings(ClientSettings.builder().build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(15)).build())
                .build();
    }
}
