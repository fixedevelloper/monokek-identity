package com.monokek.identity.security;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The grace window must survive a restart of the identity service: the real Jdbc authorization service and the real
 * migration (V2) on H2, and a "restart" = a brand-new {@link GraceRefreshAuthorizationService} over the same database.
 */
class DurableGraceWindowTest {

    private static final RegisteredClient CLIENT = RegisteredClient.withId("c1").clientId("pos")
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN).build();

    private static final class TestClock extends Clock {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId z) { return this; }
        @Override public Instant instant() { return now; }
    }

    private EmbeddedDatabase db;
    private JdbcTemplate jdbc;
    private final TestClock clock = new TestClock();

    @BeforeEach
    void setUp() {
        db = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2)
                .addScript("org/springframework/security/oauth2/server/authorization/oauth2-authorization-schema.sql")
                .addScript("db/migration/V2__oauth2_rotated_refresh_token.sql").build();
        jdbc = new JdbcTemplate(db);
    }

    @AfterEach
    void tearDown() {
        db.shutdown();
    }

    /** A fresh service instance over the same database, as after a restart/redeploy. */
    private GraceRefreshAuthorizationService instance() {
        return new GraceRefreshAuthorizationService(
                new JdbcOAuth2AuthorizationService(jdbc, new InMemoryRegisteredClientRepository(CLIENT)),
                Duration.ofSeconds(60), clock, new JdbcRotatedTokenStore(jdbc));
    }

    private static OAuth2Authorization auth(OAuth2Authorization base, String refresh) {
        Instant now = Instant.parse("2026-01-01T00:00:00Z");
        OAuth2Authorization.Builder b = base == null
                ? OAuth2Authorization.withRegisteredClient(CLIENT).principalName("u").authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                : OAuth2Authorization.from(base);
        return b.token(new OAuth2RefreshToken(refresh, now, now.plus(Duration.ofDays(30)))).build();
    }

    private static String refreshOf(OAuth2Authorization a) {
        return a.getRefreshToken().getToken().getTokenValue();
    }

    @Test
    void lostResponseIsRescuedEvenAfterARestart() {
        OAuth2Authorization first = auth(null, "R1");
        instance().save(first);
        instance().save(auth(first, "R2")); // refresh happened, its response was lost, then the service restarts

        OAuth2Authorization viaOld = instance().findByToken("R1", OAuth2TokenType.REFRESH_TOKEN);

        assertThat(viaOld).as("old token resolves through the NEW instance").isNotNull();
        assertThat(refreshOf(viaOld)).isEqualTo("R2");
    }

    @Test
    void windowStillCloses() {
        OAuth2Authorization first = auth(null, "R1");
        GraceRefreshAuthorizationService a = instance();
        a.save(first);
        a.save(auth(first, "R2"));

        clock.now = clock.now.plusSeconds(61);

        assertThat(instance().findByToken("R1", OAuth2TokenType.REFRESH_TOKEN)).isNull();
        assertThat(jdbc.queryForObject("SELECT COUNT(*) FROM oauth2_rotated_refresh_token", Integer.class))
                .as("expired row cleaned on lookup").isZero();
    }

    @Test
    void theOldTokenIsNeverStoredInClear() {
        OAuth2Authorization first = auth(null, "R1-secret-value");
        GraceRefreshAuthorizationService a = instance();
        a.save(first);
        a.save(auth(first, "R2"));

        String stored = jdbc.queryForObject("SELECT token_hash FROM oauth2_rotated_refresh_token", String.class);

        assertThat(stored).hasSize(64).doesNotContain("R1-secret-value");
    }

    @Test
    void logoutLeavesNoGraceBehindAcrossRestarts() {
        OAuth2Authorization first = auth(null, "R1");
        GraceRefreshAuthorizationService a = instance();
        a.save(first);
        OAuth2Authorization second = auth(first, "R2");
        a.save(second);

        instance().remove(second);

        assertThat(instance().findByToken("R1", OAuth2TokenType.REFRESH_TOKEN)).isNull();
    }

    @Test
    void aBrokenGraceTableNeverFailsTheRefreshItWasMeantToRescue() {
        OAuth2Authorization first = auth(null, "R1");
        GraceRefreshAuthorizationService a = instance();
        a.save(first);
        jdbc.execute("DROP TABLE oauth2_rotated_refresh_token");

        // rotation and lookups keep working, there is just no grace window
        a.save(auth(first, "R2"));
        assertThat(a.findByToken("R1", OAuth2TokenType.REFRESH_TOKEN)).isNull();
        assertThat(refreshOf(a.findByToken("R2", OAuth2TokenType.REFRESH_TOKEN))).isEqualTo("R2");
    }
}
