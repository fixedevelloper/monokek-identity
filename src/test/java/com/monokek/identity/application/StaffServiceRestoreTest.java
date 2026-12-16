package com.monokek.identity.application;

import com.monokek.identity.common.ApiException;
import com.monokek.identity.domain.User;
import com.monokek.identity.domain.UserRepository;
import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class StaffServiceRestoreTest {

    private final UserRepository users = mock(UserRepository.class);
    private final SessionRevoker sessions = mock(SessionRevoker.class);
    private final StaffAccessPolicy policy = mock(StaffAccessPolicy.class);
    private final ActivityNotifier notifier = mock(ActivityNotifier.class);
    private final StaffService service = new StaffService(users, null, null, null, notifier, null, policy, sessions);
    private final User admin = mock(User.class);

    @Test
    void restoringReopensTheAccountWithoutItsOldPinOrSessions() {
        User user = User.register("Awa", "awa@x.com", null, "hash", mock(com.monokek.identity.domain.Role.class));
        user.setPinCode("pin-hash");
        user.setActive(false);
        user.revokeAccess();
        UUID uuid = UUID.randomUUID();
        when(users.findRevokedByUuid(uuid.toString())).thenReturn(Optional.of(user));
        when(users.save(user)).thenReturn(user);
        when(admin.getId()).thenReturn(1L);

        service.restore(uuid, admin);

        assertThat(user.getDeletedAt()).isNull();
        assertThat(user.isActive()).isTrue();
        assertThat(user.getPinCode()).isNull();
        verify(policy).checkManage(admin, user);
        verify(sessions).revokeAll(user.getId());
        verify(notifier).accessRestored(user.getId(), user.getUuid(), 1L);
    }

    @Test
    void nothingToRestoreIsRefused() {
        when(users.findRevokedByUuid(any())).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.restore(UUID.randomUUID(), admin)).isInstanceOf(ApiException.class);
        verify(users, never()).save(any());
    }
}
