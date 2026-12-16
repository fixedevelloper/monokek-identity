package com.monokek.identity.application;

import com.monokek.identity.common.ApiException;
import com.monokek.identity.domain.Role;
import com.monokek.identity.domain.User;
import com.monokek.identity.domain.UserRepository;
import com.monokek.identity.security.AttemptLimiter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** A manager's PIN authorises in every branch; clock-in stays confined to the branch. */
class AuthServiceApproverPinTest {

    private final UserRepository users = mock(UserRepository.class);
    private final PasswordEncoder encoder = mock(PasswordEncoder.class);
    private final AuthService service = new AuthService(users, encoder, new AttemptLimiter(), org.mockito.Mockito.mock(DutyBranchResolver.class));

    private final User manager = user(1L, "manager", 1L, "1111");
    private final User admin = user(2L, "admin", null, "2222");
    // same PIN as the manager of the other branch
    private final User cashier = user(3L, "cashier", 2L, "1111");
    private final User waiter = user(4L, "waiter", 2L, "4444");

    @BeforeEach
    void setUp() {
        when(encoder.matches(any(), any())).thenAnswer(i -> i.getArgument(0).toString().equals(i.getArgument(1)));
        when(users.findAll()).thenReturn(List.of(manager, admin, cashier, waiter));
        when(users.findByBranchIdAndActiveTrue(2L)).thenReturn(List.of(cashier, waiter));
    }

    private static User user(Long id, String role, Long branchId, String pin) {
        User user = User.register(role, role + "@x.test", null, "hash", new Role(role));
        ReflectionTestUtils.setField(user, "id", id);
        user.setBranchId(branchId);
        user.setPinCode(pin);
        return user;
    }

    @Test
    void aManagerOfAnotherBranchCanApprove() {
        assertSame(manager, service.lookupByPin(2L, "1111", true));
    }

    @Test
    void anAdminWithoutABranchCanApprove() {
        assertSame(admin, service.lookupByPin(2L, "2222", true));
    }

    @Test
    void clockInStaysInTheBranch() {
        assertSame(cashier, service.lookupByPin(2L, "1111"));
        assertThrows(ApiException.class, () -> service.lookupByPin(2L, "2222"));
    }

    @Test
    void aColleaguesPinIsStillIdentifiedSoTheCallerCanRefuseTheRole() {
        assertSame(waiter, service.lookupByPin(2L, "4444", true));
    }

    @Test
    void twoApproversCannotShareAPin() {
        User other = user(5L, "manager", 3L, null);

        ApiException e = assertThrows(ApiException.class, () -> service.updatePin(other, "1111"));

        assertEquals(409, e.getStatus().value());
    }
}
