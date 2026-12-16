package com.monokek.identity.application;

import com.monokek.identity.common.ApiException;
import com.monokek.identity.security.AttemptLimiter;
import com.monokek.identity.domain.User;
import com.monokek.identity.domain.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Credential verification/management: PIN and password. Login itself (issuing a
 * token) is handled by the custom OAuth2 password grant in the security package,
 * not here — these are plain, already-authenticated operations on top of an
 * existing session, exactly like before the extraction.
 */
@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AttemptLimiter attemptLimiter;

    private final DutyBranchResolver dutyBranch;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder, AttemptLimiter attemptLimiter,
                       DutyBranchResolver dutyBranch) {
        this.dutyBranch = dutyBranch;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.attemptLimiter = attemptLimiter;
    }

    @Transactional(readOnly = true)
    public void verifyPin(User user, String pin) {
        String key = AttemptLimiter.userPinKey(user.getId());
        attemptLimiter.check(key, AttemptLimiter.PIN_MAX_FAILURES, AttemptLimiter.PIN_WINDOW);
        if (user.getPinCode() == null || !passwordEncoder.matches(pin, user.getPinCode())) {
            attemptLimiter.recordFailure(key, AttemptLimiter.PIN_WINDOW);
            throw new ApiException(HttpStatus.BAD_REQUEST, "Code PIN invalide");
        }
        attemptLimiter.reset(key);
    }

    @Transactional
    public void updatePin(User user, String pin) {
        ensurePinIsUnique(pin, user.getId());
        if (isApprover(user)) {
            ensurePinIsUniqueAmongApprovers(pin, user.getId());
        }
        user.setPinCode(passwordEncoder.encode(pin));
        userRepository.save(user);
    }

    /**
     * Resolves which active user of {@code branchId} owns {@code pin} — the lookup a shared POS terminal needs for
     * self-service clock-in/out. The people of a branch are those based there plus those the planning sends there
     * today. Bcrypt hashes are one-way, so every candidate is tried.
     */
    @Transactional(readOnly = true)
    public User lookupByPin(Long branchId, String pin) {
        return lookupByPin(branchId, pin, false);
    }

    /**
     * Same lookup, but with {@code approval} the PIN of a manager or admin is accepted whatever their branch: they may authorise a
     * cancellation anywhere. A colleague of the branch who is not an approver is still returned when no approver owns the PIN, so
     * the caller can answer "not a manager" rather than "wrong PIN".
     */
    @Transactional(readOnly = true)
    public User lookupByPin(Long branchId, String pin, boolean approval) {
        // Counted per branch, not per caller: the lookup tests a PIN against every colleague of the
        // branch, so what an attacker brute-forces is the branch's whole PIN space.
        String key = AttemptLimiter.branchPinKey(branchId);
        attemptLimiter.check(key, AttemptLimiter.PIN_MAX_FAILURES, AttemptLimiter.PIN_WINDOW);
        Map<Long, User> candidates = new LinkedHashMap<>();
        userRepository.findByBranchIdAndActiveTrue(branchId).forEach(u -> candidates.put(u.getId(), u));
        Set<Long> visitors = dutyBranch.visitorsOf(branchId);
        if (!visitors.isEmpty()) {
            userRepository.findByIdIn(visitors).stream().filter(User::isActive).forEach(u -> candidates.put(u.getId(), u));
        }
        List<User> matches = candidates.values().stream().filter(candidate -> ownsPin(candidate, pin)).toList();
        User found = matches.isEmpty() ? null : matches.get(0);
        if (approval) {
            found = matches.stream().filter(AuthService::isApprover).findFirst()
                    .orElseGet(() -> userRepository.findAll().stream()
                            .filter(candidate -> candidate.isActive() && isApprover(candidate) && ownsPin(candidate, pin))
                            .findFirst()
                            .orElse(matches.isEmpty() ? null : matches.get(0)));
        } else if (matches.size() > 1) {
            // two PINs chosen before rotations existed now meet in one branch: naming the wrong person is worse than refusing
            throw ApiException.conflict("Ce code PIN est partagé par deux personnes : l'une d'elles doit en changer.");
        }
        if (found == null) {
            attemptLimiter.recordFailure(key, AttemptLimiter.PIN_WINDOW);
            throw ApiException.badRequest("Code PIN invalide");
        }
        return found;
    }

    /** Anyone can be planned in any branch, so a PIN names one person across the whole company. */
    private void ensurePinIsUnique(String pin, Long excludingUserId) {
        boolean collision = userRepository.findAll().stream()
                .filter(candidate -> !candidate.getId().equals(excludingUserId))
                .anyMatch(candidate -> candidate.isActive() && ownsPin(candidate, pin));
        if (collision) {
            throw ApiException.conflict("Ce code PIN est déjà utilisé par un autre membre de l'équipe.");
        }
    }

    /** Approver PINs work in every branch, so two approvers must never share one: the audit trail names whoever typed it. */
    private void ensurePinIsUniqueAmongApprovers(String pin, Long excludingUserId) {
        boolean collision = userRepository.findAll().stream()
                .filter(candidate -> !candidate.getId().equals(excludingUserId))
                .anyMatch(candidate -> candidate.isActive() && isApprover(candidate) && ownsPin(candidate, pin));
        if (collision) {
            throw ApiException.conflict("Ce code PIN est déjà utilisé par un autre manager.");
        }
    }

    private boolean ownsPin(User candidate, String pin) {
        return candidate.getPinCode() != null && passwordEncoder.matches(pin, candidate.getPinCode());
    }

    private static boolean isApprover(User user) {
        return user.getRoles().stream()
                .anyMatch(r -> "admin".equalsIgnoreCase(r.getName()) || "manager".equalsIgnoreCase(r.getName()));
    }

    @Transactional
    public void updatePassword(User user, String oldPassword, String newPassword, String confirmation) {
        // A stolen access token must not be enough to guess the account's current password.
        String key = AttemptLimiter.passwordChangeKey(user.getId());
        attemptLimiter.check(key, AttemptLimiter.LOGIN_MAX_FAILURES, AttemptLimiter.LOGIN_WINDOW);
        if (!passwordEncoder.matches(oldPassword, user.getPassword())) {
            attemptLimiter.recordFailure(key, AttemptLimiter.LOGIN_WINDOW);
            throw ApiException.badRequest("L'ancien mot de passe est incorrect.");
        }
        attemptLimiter.reset(key);
        if (!newPassword.equals(confirmation)) {
            throw ApiException.badRequest("La confirmation du mot de passe ne correspond pas.");
        }
        user.setPassword(passwordEncoder.encode(newPassword));
        userRepository.save(user);
    }
}
