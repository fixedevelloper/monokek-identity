package com.monokek.identity.application;

import com.monokek.identity.domain.User;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Which branch someone works in right now: rotations are planned in monokek-spring's {@code shifts} table (same
 * database, read-only here), the user row only holds their home branch.
 * <ol>
 *   <li>an open cash session pins them to that register's branch until it is closed;</li>
 *   <li>else the shift in progress, else today's next (or last) shift — a day starts at 05:00, so a night shift does
 *       not switch branch in the middle of service;</li>
 *   <li>else the home branch.</li>
 * </ol>
 * An account without a home branch (owner) is never confined by the planning.
 */
@Component
public class DutyBranchResolver {

    private static final Logger log = LoggerFactory.getLogger(DutyBranchResolver.class);
    private static final LocalTime DAY_START = LocalTime.of(5, 0);

    /** {@code validUntil}: when the answer may change, so tokens must not outlive it. Null = no limit. */
    public record Duty(Long branchId, Instant validUntil) {
    }

    record Slot(long branchId, LocalDateTime startsAt, LocalDateTime endsAt) {
    }

    private final JdbcTemplate jdbcTemplate;
    private final ZoneId zone;
    private final Clock clock;

    @Autowired
    public DutyBranchResolver(JdbcTemplate jdbcTemplate,
                              @Value("${app.identity.business-time-zone:Africa/Douala}") String zone) {
        this(jdbcTemplate, ZoneId.of(zone), Clock.systemUTC());
    }

    DutyBranchResolver(JdbcTemplate jdbcTemplate, ZoneId zone, Clock clock) {
        this.jdbcTemplate = jdbcTemplate;
        this.zone = zone;
        this.clock = clock;
    }

    public Duty resolve(User user) {
        Long home = user.getBranchId();
        if (home == null) {
            return new Duty(null, null);
        }
        LocalDateTime now = LocalDateTime.ofInstant(clock.instant(), zone);
        try {
            List<Slot> slots = slots(user.getId(), now);
            Long planned = plannedAt(slots, home, now);
            Long till = openTillBranch(user.getId());
            if (till != null) {
                // closing the till may move them: check again soon
                Instant soon = till.equals(planned) ? nextChange(slots, home, now) : clock.instant().plusSeconds(900);
                return new Duty(till, soon);
            }
            return new Duty(planned, nextChange(slots, home, now));
        } catch (DataAccessException e) {
            // never lock someone out because the planning cannot be read
            log.warn("Planning illisible, succursale d'attache utilisée pour l'utilisateur {}: {}", user.getId(), e.getMessage());
            return new Duty(home, null);
        }
    }

    /** Users whom the planning (or an open till) places in {@code branchId} today, on top of those based there. */
    public Set<Long> visitorsOf(Long branchId) {
        LocalDateTime now = LocalDateTime.ofInstant(clock.instant(), zone);
        LocalDateTime dayStart = businessDay(now).atTime(DAY_START);
        try {
            Set<Long> ids = new HashSet<>(jdbcTemplate.queryForList(
                    "SELECT user_id FROM shifts WHERE branch_id = ? AND ((starts_at >= ? AND starts_at < ?) OR (starts_at <= ? AND ends_at > ?))",
                    Long.class, branchId, dayStart, dayStart.plusDays(1), now, now));
            ids.addAll(jdbcTemplate.queryForList(
                    "SELECT s.user_id FROM cash_sessions s JOIN cash_registers r ON r.id = s.register_id WHERE r.branch_id = ? AND s.closed_at IS NULL",
                    Long.class, branchId));
            return ids;
        } catch (DataAccessException e) {
            log.warn("Planning illisible pour la succursale {}: {}", branchId, e.getMessage());
            return Set.of();
        }
    }

    private List<Slot> slots(Long userId, LocalDateTime now) {
        return jdbcTemplate.query(
                "SELECT branch_id, starts_at, ends_at FROM shifts WHERE user_id = ? AND starts_at >= ? AND starts_at < ? ORDER BY starts_at",
                (rs, i) -> new Slot(rs.getLong(1), rs.getObject(2, LocalDateTime.class), rs.getObject(3, LocalDateTime.class)),
                userId, now.minusDays(2), now.plusDays(2));
    }

    private Long openTillBranch(Long userId) {
        List<Long> branch = jdbcTemplate.queryForList(
                "SELECT r.branch_id FROM cash_sessions s JOIN cash_registers r ON r.id = s.register_id WHERE s.user_id = ? AND s.closed_at IS NULL LIMIT 1",
                Long.class, userId);
        return branch.isEmpty() ? null : branch.get(0);
    }

    static LocalDate businessDay(LocalDateTime at) {
        return at.toLocalTime().isBefore(DAY_START) ? at.toLocalDate().minusDays(1) : at.toLocalDate();
    }

    static Long plannedAt(List<Slot> slots, Long home, LocalDateTime at) {
        for (Slot s : slots) {
            if (!s.startsAt().isAfter(at) && s.endsAt().isAfter(at)) {
                return s.branchId();
            }
        }
        LocalDate day = businessDay(at);
        List<Slot> today = slots.stream().filter(s -> businessDay(s.startsAt()).equals(day)).toList();
        if (today.isEmpty()) {
            return home;
        }
        return today.stream().filter(s -> s.endsAt().isAfter(at)).findFirst().orElse(today.get(today.size() - 1)).branchId();
    }

    /** First moment the planned branch differs, at the latest the start of the next day. */
    private Instant nextChange(List<Slot> slots, Long home, LocalDateTime now) {
        LocalDateTime nextDay = businessDay(now).plusDays(1).atTime(DAY_START);
        Long current = plannedAt(slots, home, now);
        List<LocalDateTime> moments = new ArrayList<>();
        slots.forEach(s -> {
            moments.add(s.startsAt());
            moments.add(s.endsAt());
        });
        return moments.stream()
                .filter(m -> m.isAfter(now) && m.isBefore(nextDay))
                .sorted()
                .filter(m -> !Objects.equals(plannedAt(slots, home, m), current))
                .findFirst()
                .orElse(nextDay)
                .atZone(zone).toInstant();
    }
}
