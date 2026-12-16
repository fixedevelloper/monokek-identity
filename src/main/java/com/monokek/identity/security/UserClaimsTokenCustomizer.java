package com.monokek.identity.security;

import com.monokek.identity.application.DutyBranchResolver;
import com.monokek.identity.domain.User;
import com.monokek.identity.domain.UserRepository;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.time.Instant;

/**
 * Embeds the same claims the old {@code JwtService.generateToken(...)} did, so
 * monokek-spring and pms-modulith need near-zero changes to their claim-reading
 * code (pms's JwtAuthoritiesConverter already reads "roles"/"permissions" this way,
 * and both use the presence of a "roles" claim to distinguish a user token from a
 * client_credentials one). Only applies to access tokens for a user —
 * client_credentials tokens (service-to-service calls) get none of this. On a fresh
 * password-grant login the user comes from {@link UserPrincipal} already in memory;
 * on a refresh_token grant the context's principal is instead the Jackson-safe
 * stand-in TokenIssuer stored on the OAuth2Authorization (see its comment), so the
 * user is re-fetched by id here — which also means a deactivated account or a stale
 * role stops getting fresh claims at the very next refresh, not just at expiry.
 */
@Component
public class UserClaimsTokenCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final UserRepository userRepository;

    private final DutyBranchResolver dutyBranch;

    public UserClaimsTokenCustomizer(UserRepository userRepository, DutyBranchResolver dutyBranch) {
        this.userRepository = userRepository;
        this.dutyBranch = dutyBranch;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;
        }

        if (context.getPrincipal() instanceof UserPrincipal userPrincipal) {
            applyClaims(context, userPrincipal.getUser());
            return;
        }

        Long userId = asUserId(context.getPrincipal().getName());
        if (userId == null) {
            // Not a user-shaped principal name at all — a client_credentials caller
            // (e.g. "monokek-spring-service"), nothing to add.
            return;
        }

        User user = userRepository.findById(userId).filter(User::isActive).orElse(null);
        if (user == null) {
            // A refresh_token for a user deactivated/deleted since it was issued. Silently
            // skipping claims here (the old behavior) would mint a token carrying no "roles"
            // claim at all — every downstream resource server would then misclassify it as a
            // client_credentials service token instead of rejecting it outright.
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT, "Ce compte n'est plus actif.", null));
        }
        applyClaims(context, user);
    }

    /**
     * The claim values go into the JWT AND, on every refresh, into the stored {@code OAuth2Authorization} (Jackson, typed). Only types
     * Spring Security's deserialization allowlist knows may be used: a {@code List.of()/.toList()} ({@code ImmutableCollections$ListN})
     * or a {@code Long} are written fine but REFUSED when the row is read back, so the refresh token that follows could never be used
     * again (the next refresh failed with 401 and the terminal was signed out). Hence {@code ArrayList} and {@code Integer}; in the JWT
     * itself these are the same JSON values as before.
     */
    private void applyClaims(JwtEncodingContext context, User user) {
        DutyBranchResolver.Duty duty = dutyBranch.resolve(user);
        context.getClaims().claims(claims -> {
            // a token must not outlive the branch it names: the terminal refreshes and moves on by itself
            if (duty.validUntil() != null && claims.get("exp") instanceof Instant expiresAt && duty.validUntil().isBefore(expiresAt)) {
                Instant floor = Instant.now().plusSeconds(60);
                claims.put("exp", duty.validUntil().isAfter(floor) ? duty.validUntil() : floor);
            }
            claims.put("uuid", user.getUuid().toString());
            claims.put("name", user.getName());
            claims.put("roles", new java.util.ArrayList<>(user.getRoles().stream().map(role -> role.getName()).toList()));
            claims.put("permissions", new java.util.ArrayList<>(user.getAllPermissionNames()));
            if (duty.branchId() != null) {
                claims.put("branch_id", Math.toIntExact(duty.branchId()));
            }
        });
    }

    private static Long asUserId(String principalName) {
        try {
            return Long.valueOf(principalName);
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
