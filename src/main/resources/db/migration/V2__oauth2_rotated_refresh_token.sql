-- Grace window of rotated refresh tokens (see GraceRefreshAuthorizationService): a token that was just replaced
-- stays usable for a short time so a lost refresh response does not log the terminal out. Kept in the database so
-- the window also survives a restart/redeploy of this service (and is shared by several instances).
-- Only a SHA-256 of the old token is stored, never the token itself. Portable SQL on purpose (tests run it on H2).
CREATE TABLE oauth2_rotated_refresh_token (
    token_hash       CHAR(64)     NOT NULL,
    authorization_id VARCHAR(100) NOT NULL,
    valid_until_ms   BIGINT       NOT NULL,
    PRIMARY KEY (token_hash)
);

CREATE INDEX idx_rotated_refresh_token_authorization ON oauth2_rotated_refresh_token (authorization_id);
CREATE INDEX idx_rotated_refresh_token_valid_until ON oauth2_rotated_refresh_token (valid_until_ms);
