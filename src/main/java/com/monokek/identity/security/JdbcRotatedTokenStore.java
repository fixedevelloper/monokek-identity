package com.monokek.identity.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

/**
 * Database-backed grace memory (table oauth2_rotated_refresh_token): survives a restart and is shared between instances.
 * Only a SHA-256 of the old token is stored. Like the grace window itself this is a convenience: a database error here is
 * logged and swallowed, it must never be able to fail the refresh it is only meant to rescue.
 */
public class JdbcRotatedTokenStore implements RotatedTokenStore {

    private static final Logger log = LoggerFactory.getLogger(JdbcRotatedTokenStore.class);

    private final JdbcTemplate jdbc;

    public JdbcRotatedTokenStore(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void remember(String oldToken, String authorizationId, Instant until, Instant now) {
        try {
            jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE valid_until_ms < ?", now.toEpochMilli());
            String hash = hash(oldToken);
            jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE token_hash = ?", hash);
            jdbc.update("INSERT INTO oauth2_rotated_refresh_token (token_hash, authorization_id, valid_until_ms) VALUES (?, ?, ?)",
                    hash, authorizationId, until.toEpochMilli());
        } catch (RuntimeException e) {
            log.warn("Fenetre de grace non enregistree pour l'autorisation {}: {}", authorizationId, e.getMessage());
        }
    }

    @Override
    public Optional<Rotated> find(String token) {
        try {
            List<Rotated> rows = jdbc.query(
                    "SELECT authorization_id, valid_until_ms FROM oauth2_rotated_refresh_token WHERE token_hash = ?",
                    (rs, i) -> new Rotated(rs.getString(1), Instant.ofEpochMilli(rs.getLong(2))), hash(token));
            return rows.stream().findFirst();
        } catch (RuntimeException e) {
            log.warn("Fenetre de grace illisible: {}", e.getMessage());
            return Optional.empty();
        }
    }

    @Override
    public void forget(String token) {
        try {
            jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE token_hash = ?", hash(token));
        } catch (RuntimeException e) {
            log.warn("Fenetre de grace non nettoyee: {}", e.getMessage());
        }
    }

    @Override
    public void forgetAuthorization(String authorizationId) {
        try {
            jdbc.update("DELETE FROM oauth2_rotated_refresh_token WHERE authorization_id = ?", authorizationId);
        } catch (RuntimeException e) {
            log.warn("Fenetre de grace non nettoyee pour l'autorisation {}: {}", authorizationId, e.getMessage());
        }
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
