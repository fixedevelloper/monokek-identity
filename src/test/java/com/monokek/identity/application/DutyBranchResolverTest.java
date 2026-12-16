package com.monokek.identity.application;

import com.monokek.identity.application.DutyBranchResolver.Slot;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class DutyBranchResolverTest {

    private static final long HOME = 1L;

    private static LocalDateTime at(int day, int hour) {
        return LocalDateTime.of(2031, 3, day, hour, 0);
    }

    private static Long branch(List<Slot> slots, LocalDateTime at) {
        return DutyBranchResolver.plannedAt(slots, HOME, at);
    }

    @Test
    void homeBranchWithoutAShift() {
        assertThat(branch(List.of(), at(3, 12))).isEqualTo(HOME);
        assertThat(branch(List.of(new Slot(2, at(4, 8), at(4, 16))), at(3, 12))).isEqualTo(HOME);
    }

    @Test
    void theDaysShiftAppliesFromFiveInTheMorningToFiveTheNextDay() {
        List<Slot> slots = List.of(new Slot(2, at(3, 9), at(3, 17)));
        assertThat(branch(slots, at(3, 4))).isEqualTo(HOME);
        assertThat(branch(slots, at(3, 6))).isEqualTo(2L);
        assertThat(branch(slots, at(3, 23))).isEqualTo(2L);
        assertThat(branch(slots, at(4, 4))).isEqualTo(2L);
        assertThat(branch(slots, at(4, 6))).isEqualTo(HOME);
    }

    @Test
    void aShiftInProgressWinsOverTheDayBoundary() {
        List<Slot> night = List.of(new Slot(2, at(3, 20), at(4, 7)));
        assertThat(branch(night, at(4, 6))).isEqualTo(2L);
        assertThat(branch(night, at(4, 8))).isEqualTo(HOME);
    }

    @Test
    void twoBranchesTheSameDaySwitchWhenTheFirstShiftEnds() {
        List<Slot> slots = List.of(new Slot(2, at(3, 8), at(3, 12)), new Slot(3, at(3, 14), at(3, 20)));
        assertThat(branch(slots, at(3, 9))).isEqualTo(2L);
        assertThat(branch(slots, at(3, 13))).isEqualTo(3L);
        assertThat(branch(slots, at(3, 22))).isEqualTo(3L);
    }
}
